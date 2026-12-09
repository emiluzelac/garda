import { rateAdvisory } from '../severity.ts';
import { advisoryUrl, fixedVersions, osvQuery, type OsvVuln, preferredAlias, publishedVersions } from '../sources.ts';
import { ScanRecorder, stage } from '../trace.ts';
import type { RanOn, ScanEvent, ScanRecord, Step } from '../types.ts';
import { DEPS_DEV_SYSTEM, type Ecosystem, ECOSYSTEMS } from '../versions.ts';
import { ScanInputError, sortVersions } from './dependencies.ts';

export const PACKAGE_STAGES = [
  stage(0, 'Scope', 'The package and version under test'),
  stage(1, 'Resolve', 'The current version, when none was given (deps.dev)'),
  stage(2, 'Query', 'Advisories on record and those affecting this version (OSV.dev)'),
  stage(3, 'Check', 'One check per advisory on record'),
];

export interface PackageScanInput {
  ecosystem: string;
  name: string;
  version?: string;
  ranOn: RanOn;
  id?: string;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
}

/**
 * Checks one version of one package. Every advisory OSV.dev has on record for the package becomes
 * a check: failed when it affects this version, passed when it does not.
 */
export async function scanPackage(input: PackageScanInput): Promise<ScanRecord> {
  const ecosystem = ECOSYSTEMS.find((e) => e.toLowerCase() === input.ecosystem.trim().toLowerCase());
  if (!ecosystem) throw new ScanInputError(`Choose one of: ${ECOSYSTEMS.join(', ')}.`);
  const name = input.name.trim();
  if (!name || name.length > 214 || /\s/.test(name)) throw new ScanInputError('Enter a package name.');
  const requested = input.version?.trim().replace(/^v(?=\d)/, ecosystem === 'Go' ? 'v' : '') || null;
  if (!requested && !DEPS_DEV_SYSTEM[ecosystem]) {
    throw new ScanInputError(`Enter a version: the current ${ecosystem} version cannot be looked up.`);
  }

  const rec = new ScanRecorder({
    id: input.id ?? `pkg-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    sourceType: 'package',
    sourceTarget: `${ecosystem}/${name}`,
    ranOn: input.ranOn,
    stages: PACKAGE_STAGES,
    title: requested ? `${name}@${requested}` : name,
    subtitle: ecosystem,
    onEvent: input.onEvent,
    signal: input.signal,
    deadlineMs: 60_000,
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: name, target: ecosystem });

  try {
    let version = requested;
    let resolveParent: Step = root;
    if (!version) {
      version = await rec.run({ parent: root, stage: 1, kind: 'api', label: `Current version of ${name}`, target: `deps.dev ${ecosystem}/${name}` }, async (step) => {
        resolveParent = step;
        const published = await publishedVersions(ecosystem, name, rec.signal);
        if (!published) throw new Error(`deps.dev does not list ${ecosystem} package "${name}".`);
        const v = published.defaultVersion ?? published.versions[published.versions.length - 1];
        if (!v) throw new Error(`No published version of ${name} was found.`);
        step.detail = `${v}, the version a fresh install gets.`;
        return v;
      });
      rec.setMeta({ title: `${name}@${version}` });
    }
    const v = version as string;

    const affectingStep = rec.step({ parent: resolveParent, stage: 2, kind: 'api', label: `Advisories affecting ${v}`, target: 'api.osv.dev/v1/query' });
    const historyStep = rec.step({ parent: resolveParent, stage: 2, kind: 'api', label: `Every advisory on record for ${name}`, target: 'api.osv.dev/v1/query' });
    // Each query's checks are made as soon as its own answer arrives: the advisories that affect
    // this version first, then the passed checks for the rest of the history, which needs both.
    const affectingP = rec.track(affectingStep, osvQuery(ecosystem, name, v, rec.signal));
    const historyP = rec.track(historyStep, osvQuery(ecosystem, name, null, rec.signal));
    const byPublished = (a: OsvVuln, b: OsvVuln) => (b.published ?? '').localeCompare(a.published ?? '');
    const [affecting, history] = await Promise.all([
      affectingP.then((found) => {
        for (const vuln of [...found].sort(byPublished)) {
          const alias = preferredAlias(vuln);
          const fixed = fixedVersions(vuln, ecosystem, name);
          const rated = rateAdvisory({ label: vuln.database_specific?.severity, vectors: vuln.severity });
          const summary = vuln.summary?.trim() || (vuln.details ?? '').split('\n')[0].trim() || `A known vulnerability in ${name}.`;
          rec.check({
            parent: affectingStep,
            name: `${name}@${v} is affected by ${alias}`,
            category: `${ecosystem} package`,
            target: `${name}@${v}`,
            status: 'failed',
            finding: {
              title: `${alias}: ${summary.length > 140 ? `${summary.slice(0, 139)}…` : summary}`,
              severity: rated.severity,
              category: `${ecosystem} package`,
              description: (vuln.details || summary).slice(0, 900),
              evidence: `OSV.dev lists ${name}@${v} as affected by ${vuln.id}${alias !== vuln.id ? ` (${alias})` : ''}. Severity: ${rated.basis}.`,
              remediation: fixed.length
                ? `Upgrade ${name} to ${sortVersions(fixed).slice(0, 3).join(' or ')} or later.`
                : `No fixed version is published for ${alias}. Read the advisory for workarounds, or replace the package.`,
              target: `${name}@${v}`,
              referenceId: alias,
              referenceUrl: advisoryUrl(vuln),
              cvss: rated.cvss,
            },
          });
        }
        return found;
      }),
      historyP,
    ]);
    const affectingIds = new Set(affecting.map((a) => a.id));
    const byId = new Map<string, OsvVuln>(history.map((h) => [h.id, h]));
    for (const a of affecting) byId.set(a.id, a);

    const ordered = [...byId.values()].sort(byPublished);
    for (const vuln of ordered) {
      if (affectingIds.has(vuln.id)) continue;
      const fixed = fixedVersions(vuln, ecosystem, name);
      rec.check({
        parent: historyStep,
        name: `${preferredAlias(vuln)} does not affect ${v}`,
        category: `${ecosystem} package`,
        target: `${name}@${v}`,
        status: 'passed',
        note: fixed.length ? `Fixed in ${sortVersions(fixed).slice(0, 3).join(', ')}.` : 'It affects other versions only.',
      });
    }
    if (ordered.length === 0) {
      rec.check({
        parent: historyStep,
        name: `No advisories on record for ${name}`,
        category: `${ecosystem} package`,
        target: `${name}@${v}`,
        status: 'passed',
      });
    }
    rec.setMeta({
      subtitle: `${ecosystem} · ${ordered.length} advisories on record · ${affecting.length} affect ${v}`,
      description: `Checked ${name}@${v} against every advisory OSV.dev has for ${name}.`,
    });
    rec.end(root, 'ok');
    return { ...rec.finish(), inventory: [{ ecosystem, name, version: v, basis: 'exact' }] };
  } catch (err) {
    return rec.fail(err);
  }
}
