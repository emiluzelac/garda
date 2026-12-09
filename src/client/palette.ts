import type { Severity, StepKind } from '../core/types.ts';

/**
 * Garda's palette, for the canvas (which cannot read CSS variables cheaply every frame).
 * The same values are the --g-* tokens in styles.css; keep the two in step.
 */
export const INK = '#eeecf7';
export const INK_2 = '#a4a0bd';
export const INK_3 = '#6e6a85';
export const LINE = '#262138';
export const LINE_2 = '#3b3456';
export const ACCENT = '#b4a6ff';
export const OK = '#32ac6c';
export const OK_INK = '#7fe0a6';
export const NODATA = '#77738f';
export const PROBLEM_INK = '#ff7184';

/** Severity colors, always shown with a word and a shape as well. */
export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: '#ff7184',
  high: '#ff9f7a',
  medium: '#f0b546',
  low: '#6cc6ff',
};

/** One color per kind of work, from the palette's series and console accents. */
export const KIND_COLOR: Record<StepKind, string> = {
  scope: INK,
  dns: '#009cee',
  http: ACCENT,
  tls: '#e88cff',
  api: '#ffd0e6',
  parse: INK_2,
  host: '#ca5daf',
  check: OK_INK,
};

export function rgba(hex: string, alpha: number): string {
  const n = Number.parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}
