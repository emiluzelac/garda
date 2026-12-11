import { addressKey } from './routes.ts';
import { type Finding, type ScanRecord, SEVERITIES, type Severity } from './types.ts';

/**
 * A finding someone has read and decided to live with, and why. The decision belongs to what was
 * scanned (a machine, a site, a repository), not to one scan: the next scan of the same thing
 * finds the same finding again and it stays accepted. It comes back as open when the finding is
 * no longer the one that was accepted: a different severity, title, target or reference.
 */
export interface AcceptedFinding {
  /** What this decision is about; see `findingKey`. */
  key: string;
  /** The address of what was scanned, as `addressKey` gives it. */
  address: string;
  title: string;
  severity: Severity;
  category: string;
  target: string;
  referenceId?: string;
  /** Why it is acceptable, in the words of whoever accepted it. */
  reason: string;
  acceptedAt: string;
}

export const MIN_REASON = 3;
export const MAX_REASON = 500;
/** More decisions than this and the list is no longer something a person keeps. */
export const MAX_ACCEPTED = 2000;

type Scanned = Pick<ScanRecord, 'sourceType' | 'sourceTarget' | 'title'>;
type Identity = Pick<Finding, 'category' | 'title' | 'target' | 'referenceId'>;

/**
 * The same finding in two scans of the same thing has the same key. A finding's own id is made
 * anew by every scan, so the key is built from what the finding says. Severity is left out and
 * compared apart, so a finding that got worse is recognized and reopened.
 */
export function findingKey(scan: Scanned, finding: Identity): string {
  return [addressKey(scan), finding.category, finding.title, finding.target, finding.referenceId ?? ''].map((part) => part.trim().toLowerCase().replace(/\s+/g, ' ')).join('\n');
}

/** The reason as it is stored: one run of text, or null when there is too little to be a reason. */
export function cleanReason(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const reason = raw.replace(/\s+/g, ' ').trim().slice(0, MAX_REASON);
  return reason.length >= MIN_REASON ? reason : null;
}

export function makeAccepted(scan: Scanned, finding: Finding, reason: string, now = new Date()): AcceptedFinding {
  return {
    key: findingKey(scan, finding),
    address: addressKey(scan),
    title: finding.title,
    severity: finding.severity,
    category: finding.category,
    target: finding.target,
    ...(finding.referenceId ? { referenceId: finding.referenceId } : {}),
    reason,
    acceptedAt: now.toISOString(),
  };
}

/** The findings of this scan that are accepted, by finding id. */
export function acceptedIn(scan: Pick<ScanRecord, 'sourceType' | 'sourceTarget' | 'title' | 'findings'>, accepted: readonly AcceptedFinding[]): Map<string, AcceptedFinding> {
  const out = new Map<string, AcceptedFinding>();
  if (accepted.length === 0 || scan.findings.length === 0) return out;
  const address = addressKey(scan);
  const byKey = new Map<string, AcceptedFinding>();
  for (const a of accepted) if (a.address === address) byKey.set(a.key, a);
  if (byKey.size === 0) return out;
  for (const f of scan.findings) {
    const a = byKey.get(findingKey(scan, f));
    if (a && a.severity === f.severity) out.set(f.id, a);
  }
  return out;
}

/** How many of this scan's findings are accepted, by severity. */
export function acceptedCounts(scan: Pick<ScanRecord, 'sourceType' | 'sourceTarget' | 'title' | 'findings'>, accepted: readonly AcceptedFinding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const a of acceptedIn(scan, accepted).values()) counts[a.severity] += 1;
  return counts;
}

/** A stored list read back: anything that is not a whole decision is dropped. */
export function sanitizeAccepted(raw: unknown): AcceptedFinding[] {
  if (!Array.isArray(raw)) return [];
  const out: AcceptedFinding[] = [];
  const seen = new Set<string>();
  const text = (v: unknown, max: number) => (typeof v === 'string' ? v.slice(0, max) : null);
  for (const item of raw.slice(0, MAX_ACCEPTED * 2)) {
    if (!item || typeof item !== 'object') continue;
    const v = item as Record<string, unknown>;
    const key = text(v.key, 2000);
    const address = text(v.address, 600);
    const title = text(v.title, 500);
    const category = text(v.category, 200);
    const target = text(v.target, 600);
    const reason = cleanReason(v.reason);
    const acceptedAt = text(v.acceptedAt, 40);
    const severity = SEVERITIES.find((s) => s === v.severity);
    if (!key || !address || title === null || category === null || target === null || !reason || !acceptedAt || !severity || seen.has(key)) continue;
    if (Number.isNaN(Date.parse(acceptedAt))) continue;
    seen.add(key);
    const referenceId = text(v.referenceId, 200);
    out.push({ key, address, title, severity, category, target, ...(referenceId ? { referenceId } : {}), reason, acceptedAt });
    if (out.length >= MAX_ACCEPTED) break;
  }
  return out;
}
