import { CheckCircleLinear, CloseCircleLinear, DangerLinear, DangerSquareLinear, DangerTriangleLinear, InfoCircleLinear, MinusCircleLinear } from '@emiluzelac/icona';
import { useId } from 'react';
import type { CheckStatus, Severity } from '../core/types.ts';
import { LOGO_HEIGHT, LOGO_MARK_Y, LOGO_WIDTH, MARK, WORDMARK } from './brandPaths.ts';

export type State = 'ok' | 'watch' | 'problem' | 'nodata';

type IconProps = { size?: number };

/** State glyphs: the shape differs per state, so color is never the only cue. */
export function StateIcon({ state, size = 16 }: { state: State } & IconProps) {
  const p = { size, className: 'g-icon', 'aria-hidden': true } as const;
  switch (state) {
    case 'ok':
      return <CheckCircleLinear {...p} />;
    case 'watch':
      return <DangerTriangleLinear {...p} />;
    case 'problem':
      return <CloseCircleLinear {...p} />;
    case 'nodata':
      return <MinusCircleLinear {...p} />;
  }
}

/** Severity glyphs: an octagon for critical, a square for high, a triangle for medium, a circle for low. */
export function SeverityIcon({ severity, size = 14 }: { severity: Severity } & IconProps) {
  const p = { size, className: 'g-icon', 'aria-hidden': true } as const;
  switch (severity) {
    case 'critical':
      return <DangerLinear {...p} />;
    case 'high':
      return <DangerSquareLinear {...p} />;
    case 'medium':
      return <DangerTriangleLinear {...p} />;
    case 'low':
      return <InfoCircleLinear {...p} />;
  }
}

export const SEVERITY_WORD: Record<Severity, string> = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW' };

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className="g-badge" data-sev={severity}>
      <SeverityIcon severity={severity} size={14} />
      <span>{SEVERITY_WORD[severity]}</span>
    </span>
  );
}

const CHECK_STATE: Record<CheckStatus, { state: State; word: string }> = {
  passed: { state: 'ok', word: 'PASSED' },
  failed: { state: 'problem', word: 'FAILED' },
  'not-checked': { state: 'nodata', word: 'NOT CHECKED' },
};

export function CheckBadge({ status }: { status: CheckStatus }) {
  const { state, word } = CHECK_STATE[status];
  return <StateBadge state={state} word={word} />;
}

export function StateBadge({ state, word }: { state: State; word: string }) {
  return (
    <span className="g-badge" data-state={state}>
      <StateIcon state={state} size={14} />
      <span>{word}</span>
    </span>
  );
}

/** The brand gradient across the mark: lavender at the top right to pink at the bottom left. */
function MarkGradient({ id }: { id: string }) {
  return (
    <defs>
      <linearGradient id={id} x1="86" y1="6" x2="14" y2="94" gradientUnits="userSpaceOnUse">
        <stop offset="0" stopColor="var(--g-brand-a)" />
        <stop offset="1" stopColor="var(--g-brand-b)" />
      </linearGradient>
    </defs>
  );
}

/** Garda's mark: the G. */
export function Mark({ size = 32, className }: IconProps & { className?: string }) {
  const id = useId().replace(/:/g, '');
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" aria-hidden="true" className={className ?? 'g-mark'}>
      <MarkGradient id={id} />
      <path d={MARK} fill={`url(#${id})`} />
    </svg>
  );
}

/** The mark and the wordmark, as in public/garda-logo.svg; the word takes the text color. */
export function Logo({ height = 40 }: { height?: number }) {
  const id = useId().replace(/:/g, '');
  return (
    <svg height={height} width={(height * LOGO_WIDTH) / LOGO_HEIGHT} viewBox={`0 0 ${LOGO_WIDTH} ${LOGO_HEIGHT}`} role="img" aria-label="Garda" className="g-logo">
      <MarkGradient id={id} />
      <g transform={`translate(0 ${LOGO_MARK_Y})`}>
        <path d={MARK} fill={`url(#${id})`} />
      </g>
      <path d={WORDMARK} fill="currentColor" />
    </svg>
  );
}
