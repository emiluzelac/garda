import { fetchJson, fetchText, HttpError } from '../http.ts';
import { ManifestError, parseManifest } from '../manifests.ts';
import { errorMessage, ScanRecorder, stage } from '../trace.ts';
import type { RanOn, ScanEvent, ScanRecord } from '../types.ts';
import { auditPackages, ScanInputError } from './dependencies.ts';

export const GITHUB_STAGES = [
  stage(0, 'Scope', 'The repository'),
  stage(1, 'Fetch', 'GitHub API and file reads'),
  stage(2, 'Parse', 'The dependency file found in the repository'),
  stage(3, 'Resolve', 'Which published versions each range allows (deps.dev)'),
  stage(4, 'Query', 'Advisory lookups (OSV.dev)'),
  stage(5, 'Check', 'Repository and dependency checks'),
];

interface RepoPayload {
  full_name: string;
  description: string | null;
  default_branch: string;
  archived: boolean;
  disabled?: boolean;
  html_url: string;
  pushed_at?: string;
  license?: { spdx_id?: string | null } | null;
}

type Listing = Array<{ name: string; path: string; type: string }>;

/** Lockfiles first: they pin what is installed. */
const DEPENDENCY_FILES = [
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'npm-shrinkwrap.json',
  'Cargo.lock',
  'poetry.lock',
  'uv.lock',
  'Pipfile.lock',
  'go.mod',
  'Gemfile.lock',
  'composer.lock',
  'package.json',
  'requirements.txt',
  'Cargo.toml',
];

export interface GitHubScanInput {
  repository: string;
  ranOn: RanOn;
  /** Server only: raises GitHub's limit from 60 to 5,000 requests an hour, and lets the scan read private repositories the token can see. */
  token?: string;
  id?: string;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
}

export function parseRepository(input: string): string {
  const clean = input
    .trim()
    .replace(/^https?:\/\/(www\.)?github\.com\//i, '')
    .replace(/\/+$/, '')
    .replace(/\.git$/, '');
  const [owner, repo] = clean.split('/').filter(Boolean);
  if (!owner || !repo || !/^[A-Za-z0-9-]{1,39}$/.test(owner) || !/^[A-Za-z0-9._-]{1,100}$/.test(repo)) {
    throw new ScanInputError('Enter a GitHub repository as owner/name, for example expressjs/express.');
  }
  return `${owner}/${repo}`;
}

/** Reads a public repository's security basics and audits the dependency file it ships. */
export async function scanGitHubRepository(input: GitHubScanInput): Promise<ScanRecord> {
  const slug = parseRepository(input.repository);
  const headers: Record<string, string> = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
  if (input.token) headers.Authorization = `Bearer ${input.token}`;
  const api = (path: string) => `https://api.github.com/repos/${slug}${path}`;
  const explain = (err: unknown) => explainGitHub(err, Boolean(input.token));

  const rec = new ScanRecorder({
    id: input.id ?? `gh-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    sourceType: 'github',
    sourceTarget: slug,
    ranOn: input.ranOn,
    stages: GITHUB_STAGES,
    title: slug,
    subtitle: 'GitHub repository',
    onEvent: input.onEvent,
    signal: input.signal,
    deadlineMs: 120_000,
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: slug, target: `github.com/${slug}` });

  try {
    const repoStep = rec.step({ parent: root, stage: 1, kind: 'api', label: 'Repository details', target: `api.github.com/repos/${slug}` });
    const rootStep = rec.step({ parent: root, stage: 1, kind: 'api', label: 'Top-level files', target: `api.github.com/repos/${slug}/contents` });
    const dotGithubStep = rec.step({ parent: root, stage: 1, kind: 'api', label: 'The .github folder', target: `api.github.com/repos/${slug}/contents/.github` });

    const [repo, listing, dotGithub] = await Promise.all([
      rec.track(repoStep, fetchJson<RepoPayload>(api(''), { headers, signal: rec.signal }).catch(explain)),
      rec.track(rootStep, fetchJson<Listing>(api('/contents'), { headers, signal: rec.signal }).catch(explain)),
      rec.track(dotGithubStep, fetchJson<Listing>(api('/contents/.github'), { headers, signal: rec.signal }).catch(explain), (r) => (r ? 'ok' : 'skipped')),
    ]);
    if (!repo) throw new Error(input.token ? `GitHub has no repository named ${slug} that GITHUB_TOKEN can read.` : `GitHub has no public repository named ${slug}.`);
    rec.setMeta({ title: repo.full_name, sourceTarget: repo.full_name, description: repo.description ?? '' });

    const files = new Set((listing ?? []).map((f) => f.name.toLowerCase()));
    const githubFiles = new Set((dotGithub ?? []).map((f) => f.name.toLowerCase()));

    // A disclosure policy: GitHub honors SECURITY.md in the root, .github/ or docs/.
    let hasPolicy = files.has('security.md') || githubFiles.has('security.md');
    let policyParent = files.has('security.md') ? rootStep : dotGithubStep;
    // A docs folder that could not be listed may hold the policy: that is unknown, not missing.
    let docsUnread: string | null = null;
    if (!hasPolicy && files.has('docs')) {
      const docsStep = rec.step({ parent: root, stage: 1, kind: 'api', label: 'The docs folder', target: `api.github.com/repos/${slug}/contents/docs` });
      policyParent = docsStep;
      try {
        const docs = await rec.track(docsStep, fetchJson<Listing>(api('/contents/docs'), { headers, signal: rec.signal }).catch(explain));
        hasPolicy = Boolean(docs?.some((f) => f.name.toLowerCase() === 'security.md'));
      } catch (err) {
        if (rec.signal.aborted) throw err;
        docsUnread = errorMessage(err);
      }
    }
    if (docsUnread !== null) {
      rec.check({
        parent: policyParent,
        name: 'SECURITY.md: not checked',
        category: 'Disclosure policy',
        target: `${repo.full_name}/SECURITY.md`,
        status: 'not-checked',
        note: `There is none in the repository root or .github/, and the docs folder could not be read. ${docsUnread}`,
      });
    } else {
      rec.check({
        parent: policyParent,
        name: hasPolicy ? 'SECURITY.md tells researchers how to report a vulnerability' : 'No SECURITY.md',
        category: 'Disclosure policy',
        target: `${repo.full_name}/SECURITY.md`,
        status: hasPolicy ? 'passed' : 'failed',
        finding: hasPolicy
          ? undefined
          : {
              title: `${repo.full_name} has no security policy`,
              severity: 'low',
              category: 'Disclosure policy',
              description: 'Without a SECURITY.md, people who find a vulnerability have no private way to report it and may open a public issue instead.',
              evidence: 'No SECURITY.md in the repository root, .github/ or docs/.',
              remediation:
                'Add SECURITY.md that names a private way to report a vulnerability (an email address, or GitHub private vulnerability reporting) and the versions you support.',
              target: `${repo.full_name}/SECURITY.md`,
              referenceUrl: 'https://docs.github.com/code-security/getting-started/adding-a-security-policy-to-your-repository',
            },
      });
    }

    const automation =
      githubFiles.has('dependabot.yml') ||
      githubFiles.has('dependabot.yaml') ||
      files.has('renovate.json') ||
      files.has('.renovaterc') ||
      files.has('.renovaterc.json') ||
      githubFiles.has('renovate.json');
    rec.check({
      parent: dotGithubStep,
      name: automation ? 'Dependency updates are automated (Dependabot or Renovate)' : 'No Dependabot or Renovate configuration',
      category: 'Supply chain',
      target: `${repo.full_name}/.github`,
      status: automation ? 'passed' : 'failed',
      note: automation ? undefined : 'Only configuration files in the repository are visible; app-level settings are not.',
      finding: automation
        ? undefined
        : {
            title: `${repo.full_name} has no dependency update automation in the repository`,
            severity: 'low',
            category: 'Supply chain',
            description: 'Without Dependabot or Renovate, vulnerable dependencies are updated only when someone remembers to.',
            evidence: 'No .github/dependabot.yml, renovate.json or .renovaterc was found.',
            remediation: 'Add .github/dependabot.yml or a Renovate configuration so security updates arrive as pull requests.',
            target: `${repo.full_name}/.github`,
            referenceUrl: 'https://docs.github.com/code-security/dependabot/dependabot-version-updates',
          },
    });

    rec.check({
      parent: repoStep,
      name: repo.archived ? 'The repository is archived' : 'The repository is maintained (not archived)',
      category: 'Maintenance',
      target: repo.full_name,
      status: repo.archived ? 'failed' : 'passed',
      finding: repo.archived
        ? {
            title: `${repo.full_name} is archived`,
            severity: 'medium',
            category: 'Maintenance',
            description: 'An archived repository receives no fixes, security fixes included.',
            evidence: `GitHub marks ${repo.full_name} as archived${repo.pushed_at ? `; last push ${repo.pushed_at.slice(0, 10)}` : ''}.`,
            remediation: 'Move to a maintained fork or an alternative package.',
            target: repo.full_name,
            referenceUrl: repo.html_url,
          }
        : undefined,
    });

    const spdx = repo.license?.spdx_id;
    const licensed = Boolean(spdx && spdx !== 'NOASSERTION');
    rec.check({
      parent: repoStep,
      name: licensed ? `License: ${spdx}` : 'No license GitHub recognizes',
      category: 'Licensing',
      target: `${repo.full_name}/LICENSE`,
      status: licensed ? 'passed' : 'failed',
      finding: licensed
        ? undefined
        : {
            title: `${repo.full_name} has no license GitHub recognizes`,
            severity: 'low',
            category: 'Licensing',
            description: 'Without a recognized license, others have no clear right to use, change or ship the code.',
            evidence: `GitHub's license field: ${spdx ?? 'none'}.`,
            remediation: 'Add a LICENSE file with a standard license text.',
            target: `${repo.full_name}/LICENSE`,
            referenceUrl: repo.html_url,
          },
    });

    rec.check({
      parent: repoStep,
      name: 'Branch protection and secret scanning',
      category: 'Repository settings',
      target: repo.full_name,
      status: 'not-checked',
      note: 'GitHub shows these settings only to people with admin access to the repository.',
    });

    const depFile = DEPENDENCY_FILES.find((f) => files.has(f.toLowerCase()));
    if (!depFile) {
      rec.check({
        parent: rootStep,
        name: 'Dependencies: no dependency file at the repository root',
        category: 'Dependencies',
        target: repo.full_name,
        status: 'not-checked',
        note: `Looked for ${DEPENDENCY_FILES.join(', ')}.`,
      });
    } else {
      // With a token the file comes through the contents API, which also reads private repositories;
      // without one the raw host serves it and spares the 60 API requests an hour.
      const viaApi = Boolean(input.token);
      const fileStep = rec.step({
        parent: rootStep,
        stage: 1,
        kind: viaApi ? 'api' : 'http',
        label: `Read ${depFile}`,
        target: viaApi ? `api.github.com/repos/${repo.full_name}/contents/${depFile}` : `raw.githubusercontent.com/${repo.full_name}/${repo.default_branch}/${depFile}`,
      });
      const request = viaApi
        ? fetchText(`https://api.github.com/repos/${repo.full_name}/contents/${depFile}?ref=${encodeURIComponent(repo.default_branch)}`, {
            headers: { ...headers, Accept: 'application/vnd.github.raw+json' },
            signal: rec.signal,
            timeoutMs: 15_000,
          }).catch(explain)
        : fetchText(`https://raw.githubusercontent.com/${repo.full_name}/${encodeURIComponent(repo.default_branch)}/${depFile}`, { signal: rec.signal, timeoutMs: 15_000 });
      const content = await rec
        .track(
          fileStep,
          request.then((text) => text ?? Promise.reject(new FileNotFound(`GitHub did not find ${depFile} on ${repo.default_branch}.`)))
        )
        .catch((err: unknown) => (err instanceof FileNotFound ? null : Promise.reject(err)));
      if (content !== null) {
        const parseStep = rec.step({ parent: fileStep, stage: 2, kind: 'parse', label: `Parse ${depFile}` });
        try {
          const manifest = parseManifest(depFile, content);
          rec.end(parseStep, 'ok', { detail: `${manifest.packages.length} packages` });
          const inventory = await auditPackages(rec, parseStep, manifest, { parse: 2, resolve: 3, query: 4, check: 5 }, `${depFile} on ${repo.default_branch}`);
          rec.end(root, 'ok');
          rec.setMeta({ subtitle: `GitHub · ${depFile} · ${manifest.packages.length} packages` });
          return { ...rec.finish(), inventory };
        } catch (err) {
          if (!(err instanceof ManifestError)) throw err;
          rec.end(parseStep, 'error', { detail: err.message });
        }
      }
    }
    rec.end(root, 'ok');
    return rec.finish();
  } catch (err) {
    return rec.fail(err);
  }
}

/** A dependency file the listing named but GitHub did not serve (HTTP 404). */
class FileNotFound extends Error {}

function explainGitHub(err: unknown, withToken: boolean): never {
  if (err instanceof HttpError && (err.status === 403 || err.status === 429)) {
    throw new Error(
      withToken
        ? "GitHub refused the request made with GITHUB_TOKEN: the token may have used up its hourly limit, or it may not be allowed to read this repository. Try again later, or check the token's access."
        : 'GitHub refused the request: its limit for unauthenticated use is 60 requests an hour per address. Try again later, or set GITHUB_TOKEN on a self-hosted server.'
    );
  }
  throw err;
}
