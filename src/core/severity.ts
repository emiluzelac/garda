import { CVSS30 } from '@pandatix/js-cvss/dist/cvss30.js';
import { CVSS31 } from '@pandatix/js-cvss/dist/cvss31.js';
import { CVSS40 } from '@pandatix/js-cvss/dist/cvss40.js';
import type { CvssRating, Severity } from './types.ts';

/** Qualitative rating from a CVSS score, per the CVSS v3.1 and v4.0 specifications. */
export function severityFromScore(score: number): Severity {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  return 'low';
}

/** Scores one CVSS vector with the specification's own formula. Null when it is not a valid vector. */
export function scoreCvssVector(vector: string): CvssRating | null {
  const v = vector.trim();
  try {
    if (v.startsWith('CVSS:4.0/')) return { version: '4.0', vector: v, score: new CVSS40(v).Score() };
    if (v.startsWith('CVSS:3.1/')) return { version: '3.1', vector: v, score: new CVSS31(v).BaseScore() };
    if (v.startsWith('CVSS:3.0/')) return { version: '3.0', vector: v, score: new CVSS30(v).BaseScore() };
  } catch {
    return null;
  }
  return null;
}

/** A word an advisory database uses for severity, if it is one we know. */
export function severityFromLabel(label: string | undefined | null): Severity | null {
  const s = (label ?? '').trim().toUpperCase();
  if (s === 'CRITICAL') return 'critical';
  if (s === 'HIGH') return 'high';
  if (s === 'MODERATE' || s === 'MEDIUM') return 'medium';
  if (s === 'LOW') return 'low';
  return null;
}

export interface RatedSeverity {
  severity: Severity;
  cvss?: CvssRating;
  /** Where the rating came from, said plainly for the evidence line. */
  basis: string;
}

/**
 * Rates an advisory: the database's own label first (GitHub reviews these), then the newest CVSS
 * vector it publishes, scored with the specification's formula. When an advisory publishes
 * neither, it is shown as medium and the evidence says so.
 */
export function rateAdvisory(input: { label?: string | null; vectors?: Array<{ type?: string; score?: string }>; numericScore?: number | null }): RatedSeverity {
  const ratings = (input.vectors ?? [])
    .map((v) => (typeof v.score === 'string' ? scoreCvssVector(v.score) : null))
    .filter((r): r is CvssRating => r !== null)
    .sort((a, b) => Number(b.version) - Number(a.version));
  const cvss = ratings[0];

  const fromLabel = severityFromLabel(input.label);
  if (fromLabel) {
    return { severity: fromLabel, cvss, basis: `rated ${input.label?.toLowerCase()} by the advisory database` };
  }
  if (cvss) {
    return { severity: severityFromScore(cvss.score), cvss, basis: `CVSS ${cvss.version} base score ${cvss.score.toFixed(1)}` };
  }
  if (typeof input.numericScore === 'number' && Number.isFinite(input.numericScore) && input.numericScore > 0) {
    return { severity: severityFromScore(input.numericScore), basis: `CVSS score ${input.numericScore.toFixed(1)}` };
  }
  return { severity: 'medium', basis: 'no severity published by the advisory, shown as medium' };
}
