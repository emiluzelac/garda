import type { InventoryEntry, RanOn, ScanEvent, ScanRecord, SourceType } from './types.ts';
import { scanAdvisoryFeed } from './scanners/advisories.ts';
import { ScanInputError, scanDependencyFile } from './scanners/dependencies.ts';
import { normalizeDomain, scanDomain } from './scanners/dns.ts';
import { parseRepository, scanGitHubRepository } from './scanners/github.ts';
import { scanPackage } from './scanners/package.ts';
import { MAX_UPLOAD_BYTES } from './catalog.ts';

export { MAX_UPLOAD_BYTES };

/** What a person asks Garda to scan. Web scans need the server; the rest run anywhere. */
export type ScanRequest =
  | { type: 'web'; url: string }
  | { type: 'dependencies'; filename: string; content: string }
  | { type: 'package'; ecosystem: string; name: string; version?: string }
  | { type: 'github'; repository: string }
  | { type: 'dns'; domain: string }
  | { type: 'advisories'; ecosystem?: string };

/** How each field is named in the messages a person reads, and what to ask for when it is missing. */
const FIELDS: Record<'url' | 'filename' | 'content' | 'ecosystem' | 'name' | 'version' | 'repository' | 'domain', { name: string; missing: string; tooLong?: string }> = {
  url: { name: 'The URL', missing: 'Enter a URL.' },
  filename: { name: 'The file name', missing: 'Enter a file name.' },
  content: { name: 'The file', missing: 'The file is empty.', tooLong: 'The file is too large.' },
  ecosystem: { name: 'The ecosystem', missing: 'Choose an ecosystem.' },
  name: { name: 'The package name', missing: 'Enter a package name.' },
  version: { name: 'The version', missing: 'Enter a version.' },
  repository: { name: 'The repository', missing: 'Enter a GitHub repository.' },
  domain: { name: 'The domain', missing: 'Enter a domain.' },
};

function field(raw: Record<string, unknown>, key: keyof typeof FIELDS, max: number, required = true): string {
  const v = raw[key];
  const words = FIELDS[key];
  if (v === undefined || v === null || v === '') {
    if (required) throw new ScanInputError(words.missing);
    return '';
  }
  if (typeof v !== 'string') throw new ScanInputError(`${words.name} must be text.`);
  if (v.length > max) throw new ScanInputError(words.tooLong ?? `${words.name} is too long.`);
  return v;
}

/** Checks the shape of a request from a browser before anything runs. */
export function parseScanRequest(raw: unknown): ScanRequest {
  if (!raw || typeof raw !== 'object') throw new ScanInputError('Send a scan request.');
  const r = raw as Record<string, unknown>;
  switch (r.type) {
    case 'web':
      return { type: 'web', url: field(r, 'url', 2048) };
    case 'dependencies':
      return { type: 'dependencies', filename: field(r, 'filename', 200), content: field(r, 'content', MAX_UPLOAD_BYTES) };
    case 'package':
      return { type: 'package', ecosystem: field(r, 'ecosystem', 20), name: field(r, 'name', 214), version: field(r, 'version', 100, false) || undefined };
    case 'github':
      return { type: 'github', repository: parseRepository(field(r, 'repository', 300)) };
    case 'dns':
      return { type: 'dns', domain: normalizeDomain(field(r, 'domain', 300)) };
    case 'advisories':
      return { type: 'advisories', ecosystem: field(r, 'ecosystem', 20, false) || undefined };
    default:
      throw new ScanInputError('Unknown scan type.');
  }
}

export interface RunHooks {
  id: string;
  ranOn: RanOn;
  onEvent?: (event: ScanEvent) => void;
  signal?: AbortSignal;
  /** Server only: a GitHub token for the higher API limit. */
  githubToken?: string;
  /** Package versions from earlier scans, for the advisory feed. */
  inventory?: () => Promise<InventoryEntry[]>;
}

/** Runs every scan type except web (which lives on the server and is passed in there). */
export async function runPortableScan(request: Exclude<ScanRequest, { type: 'web' }>, hooks: RunHooks): Promise<ScanRecord> {
  const common = { ranOn: hooks.ranOn, id: hooks.id, onEvent: hooks.onEvent, signal: hooks.signal };
  switch (request.type) {
    case 'dependencies':
      return (await scanDependencyFile({ ...common, filename: request.filename, content: request.content })).scan;
    case 'package':
      return scanPackage({ ...common, ecosystem: request.ecosystem, name: request.name, version: request.version });
    case 'github':
      return scanGitHubRepository({ ...common, repository: request.repository, token: hooks.githubToken });
    case 'dns':
      return scanDomain({ ...common, domain: request.domain });
    case 'advisories':
      return scanAdvisoryFeed({ ...common, ecosystem: request.ecosystem, inventory: (await hooks.inventory?.()) ?? [], token: hooks.githubToken });
  }
}

export function sourceTypeOf(request: ScanRequest): SourceType {
  return request.type;
}
