import { CheckCircleLinear, CloseCircleLinear, DangerLinear, DangerSquareLinear, DangerTriangleLinear, InfoCircleLinear, MinusCircleLinear } from '@emiluzelac/icona';
import { useId } from 'react';
import type { CheckStatus, Severity } from '../core/types.ts';
import { MARK_ARC, MARK_RINGS, WORDMARK } from './brandPaths.ts';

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

/** The two gradients the mark's rings and outer arc are painted with, along the brand files' axes. */
function MarkGradients({ id }: { id: string }) {
  const stops = (
    <>
      <stop offset="0" stopColor="var(--g-brand-a)" />
      <stop offset="1" stopColor="var(--g-brand-b)" />
    </>
  );
  return (
    <defs>
      <linearGradient id={`${id}r`} x1="70.31" y1="-15.76" x2="30.07" y2="69.36" gradientUnits="userSpaceOnUse">
        {stops}
      </linearGradient>
      <linearGradient id={`${id}a`} x1="105.3" y1=".78" x2="65.06" y2="85.9" gradientUnits="userSpaceOnUse">
        {stops}
      </linearGradient>
    </defs>
  );
}

/** Garda's mark: a G inside broken rings. */
export function Mark({ size = 32, className }: IconProps & { className?: string }) {
  const id = useId().replace(/:/g, '');
  return (
    <svg width={size} height={size} viewBox="0 0 93.79 93.45" aria-hidden="true" className={className ?? 'g-mark'}>
      <MarkGradients id={id} />
      <path d={MARK_RINGS} fill={`url(#${id}r)`} />
      <path d={MARK_ARC} fill={`url(#${id}a)`} />
    </svg>
  );
}

/** Space between the mark and the word, in the logo's units; the brand file's own was too tight. */
const LOGO_GAP = 16;
const LOGO_WIDTH = 422.04 + LOGO_GAP;

/** The mark and the wordmark, as in public/garda-logo.svg; the word takes the text color. */
export function Logo({ height = 40 }: { height?: number }) {
  const id = useId().replace(/:/g, '');
  return (
    <svg height={height} width={(height * LOGO_WIDTH) / 140.65} viewBox={`0 0 ${LOGO_WIDTH} 140.65`} role="img" aria-label="Garda" className="g-logo">
      <MarkGradients id={id} />
      <g transform="translate(0 33.3)">
        <path d={MARK_RINGS} fill={`url(#${id}r)`} />
        <path d={MARK_ARC} fill={`url(#${id}a)`} />
      </g>
      <path d={WORDMARK} fill="currentColor" transform={`translate(${LOGO_GAP} 0)`} />
    </svg>
  );
}
