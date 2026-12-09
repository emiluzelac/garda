import { PauseLinear, PlayLinear, RestartLinear } from '@emiluzelac/icona';
import { type CSSProperties, memo, useEffect, useMemo, useRef, useState } from 'react';
import { type Finding, type ScanRecord, SEVERITIES, type Severity } from '../../core/types.ts';
import type { Playback } from '../hooks.ts';
import { SEVERITY_WORD, SeverityBadge, SeverityIcon, type State } from '../icons.tsx';
import { KIND_COLOR, SEVERITY_COLOR } from '../palette.ts';
import { Rich } from '../text.tsx';
import { type ActivityItem, formatClock, formatMs, KIND_LABEL, type Snapshot, SPEEDS, speedLabel } from '../timeline.ts';

const RAN_ON_WORD = { server: 'on the server', agent: 'by the agent', browser: 'in this browser' } as const;

function findingsState(sev: Record<Severity, number>, finished: boolean): State | undefined {
  if (sev.critical + sev.high > 0) return 'problem';
  if (sev.medium + sev.low > 0) return 'watch';
  return finished ? 'ok' : undefined;
}

export function Kpis({ scan, snapshot }: { scan: ScanRecord; snapshot: Snapshot }) {
  const atEnd = snapshot.playheadMs >= scan.durationMs && scan.status !== 'running';
  const fState = findingsState(snapshot.severity, atEnd);
  const c = snapshot.checks;
  // A failed check is as serious as what it found, so the tile takes the findings' state.
  const cState: State | undefined = c.failed > 0 ? fState : atEnd && c.total > 0 && c.passed === c.total ? 'ok' : undefined;
  const started = new Date(scan.startedAt);
  return (
    <section className="g-kpis" aria-label="This scan">
      <div className="g-kpi">
        <span className="g-kpi-l">Duration</span>
        <span className="g-kpi-v">
          <span className="g-kpi-n">{formatMs(scan.durationMs).replace(/ (ms|s|min.*)$/, '')}</span>
          <span className="g-kpi-u">{formatMs(scan.durationMs).match(/ (ms|s|min.*)$/)?.[1]}</span>
        </span>
        <span className="g-kpi-f">
          measured {RAN_ON_WORD[scan.ranOn]} · {started.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}
        </span>
      </div>
      <div className="g-kpi">
        <span className="g-kpi-l">Steps</span>
        <span className="g-kpi-v">
          <span className="g-kpi-n">{snapshot.work.done}</span>
          <span className="g-kpi-of">/ {snapshot.work.total}</span>
        </span>
        <span className="g-kpi-f">{snapshot.work.running > 0 ? `${snapshot.work.running} in flight` : 'requests, lookups and reads'}</span>
      </div>
      <div className="g-kpi" data-state={cState}>
        <span className="g-kpi-l">Checks passed</span>
        <span className="g-kpi-v">
          <span className="g-kpi-n" data-state={cState === 'ok' ? 'ok' : undefined}>
            {c.passed}
          </span>
          <span className="g-kpi-of">/ {c.total}</span>
        </span>
        <span className="g-kpi-f">
          {c.failed} failed · {c.notChecked} not checked
        </span>
      </div>
      <div className="g-kpi" data-state={fState}>
        <span className="g-kpi-l">Findings</span>
        <span className="g-kpi-v">
          <span className="g-kpi-n" data-state={fState}>
            {snapshot.findings.length}
          </span>
        </span>
        <span className="g-sevs">
          {SEVERITIES.map((s) => (
            <span key={s} className="g-sev" data-sev={s} data-n={snapshot.severity[s] > 0 ? 1 : 0}>
              <SeverityIcon severity={s} size={12} />
              <span className="g-num">{snapshot.severity[s]}</span>
              <span className="g-sr">{SEVERITY_WORD[s].toLowerCase()}</span>
            </span>
          ))}
        </span>
      </div>
    </section>
  );
}

const PAGE = 8;

export const FindingsPanel = memo(function FindingsPanel({
  findings,
  total,
  panes,
  selectedId,
  focusId,
  stepLabel,
  onOpen,
  onHover,
  order,
}: {
  /** Findings up to the playhead, in `order`. */
  findings: Finding[];
  /** All findings in the scan. */
  total: number;
  /** Newest first while the scan plays out, worst first once it has ended. */
  order: 'found' | 'worst';
  /** True when the rail is a viewport-high pane that scrolls on its own. */
  panes: boolean;
  selectedId: string | null;
  /** The finding the trace is joined to. */
  focusId: string | null;
  stepLabel: (stepId: string) => string | null;
  onOpen: (f: Finding) => void;
  /** The step behind the card under the pointer or focus, or null when there is none. */
  onHover: (stepId: string | null) => void;
}) {
  const [filter, setFilter] = useState<Severity | null>(null);
  // Said once when the replay ends and the list becomes the report, not on every finding.
  const [announce, setAnnounce] = useState('');
  const firstOrder = useRef(true);
  useEffect(() => {
    if (firstOrder.current) {
      firstOrder.current = false;
      return;
    }
    setAnnounce(order === 'worst' ? 'The replay has ended. Findings are listed worst first.' : 'Findings are listed newest first while the replay runs.');
  }, [order]);
  const [shown, setShown] = useState(PAGE);
  const counts = useMemo(() => {
    const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) c[f.severity] += 1;
    return c;
  }, [findings]);
  const list = filter ? findings.filter((f) => f.severity === filter) : findings;
  const visible = panes ? list : list.slice(0, shown);
  const worst = SEVERITIES.find((s) => counts[s] > 0);
  const state: State | undefined = worst === 'critical' || worst === 'high' ? 'problem' : worst ? 'watch' : undefined;

  return (
    <section className="g-panel" data-state={state} aria-labelledby="g-findings-h">
      <header className="g-panel-h">
        <span className="g-pnum">02</span>
        <h2 id="g-findings-h" className="g-ptitle">
          Findings
        </h2>
        <span className="g-role">
          {findings.length < total ? `${findings.length} of ${total} so far` : `${total} in this scan`}
          {findings.length > 1 && <span className="g-dim"> · {order === 'found' ? 'newest first' : 'worst first'}</span>}
        </span>
        <span className="g-sr" role="status">
          {announce}
        </span>
      </header>
      <div className="g-filters" role="group" aria-label="Filter findings by severity">
        <button type="button" className="g-chip" aria-pressed={filter === null} onClick={() => setFilter(null)}>
          All <span className="g-num g-dim">{findings.length}</span>
        </button>
        {SEVERITIES.map((s) => (
          <button
            key={s}
            type="button"
            className="g-chip"
            title={s[0].toUpperCase() + s.slice(1)}
            aria-pressed={filter === s}
            onClick={() => setFilter(filter === s ? null : s)}
            disabled={counts[s] === 0 && filter !== s}
          >
            <span style={{ color: filter === s ? undefined : SEVERITY_COLOR[s], display: 'inline-flex' }}>
              <SeverityIcon severity={s} size={12} />
            </span>
            <span className="g-chip-w">{s[0].toUpperCase() + s.slice(1)}</span> <span className="g-num g-dim">{counts[s]}</span>
          </button>
        ))}
      </div>
      <div className={panes ? 'g-scroll' : undefined}>
        {list.length === 0 ? (
          <p className="g-note">{total === 0 ? 'Nothing found. Every check that ran is in the trace.' : 'None yet at this point in the replay.'}</p>
        ) : (
          <ul className="g-list" data-findings-list="" onMouseLeave={() => onHover(null)}>
            {visible.map((f) => (
              <li key={f.id}>
                <button
                  type="button"
                  className="g-row"
                  data-finding={f.id}
                  data-step={f.stepId}
                  data-sev={f.severity}
                  data-focus={focusId === f.id || undefined}
                  aria-current={selectedId === f.id ? 'true' : undefined}
                  onClick={() => onOpen(f)}
                  onMouseEnter={() => onHover(f.stepId)}
                  onFocus={() => onHover(f.stepId)}
                  onBlur={() => onHover(null)}
                >
                  <span className="g-row-t">
                    <Rich text={f.title} />
                  </span>
                  <SeverityBadge severity={f.severity} />
                  <span className="g-row-m">
                    <span>{f.category}</span>
                    {f.referenceId && <span className="g-num">{f.referenceId}</span>}
                    {f.confidence === 'likely' && <span className="g-likely">likely</span>}
                    <span className="g-num">T+{formatMs(f.atMs)}</span>
                  </span>
                  {stepLabel(f.stepId) && (
                    <span className="g-row-by">
                      <span className="g-row-dia" aria-hidden="true" />
                      found by <Rich text={stepLabel(f.stepId) ?? ''} />
                    </span>
                  )}
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      {!panes && list.length > visible.length && (
        <button type="button" className="g-btn g-more" onClick={() => setShown((n) => n + PAGE * 2)}>
          Show {Math.min(PAGE * 2, list.length - visible.length)} more
        </button>
      )}
    </section>
  );
});

export const ActivityPanel = memo(function ActivityPanel({
  items,
  scan,
  panes,
  onOpenStep,
}: {
  items: ActivityItem[];
  scan: ScanRecord;
  panes: boolean;
  onOpenStep: (stepId: string) => void;
}) {
  const [shown, setShown] = useState(PAGE);
  const kindOf = useMemo(() => new Map(scan.steps.map((s) => [s.id, s.kind])), [scan.steps]);
  const visible = panes ? items : items.slice(0, shown);
  return (
    <section className="g-panel" aria-labelledby="g-activity-h">
      <header className="g-panel-h">
        <span className="g-pnum">03</span>
        <h2 id="g-activity-h" className="g-ptitle">
          Activity
        </h2>
        <span className="g-role">newest first</span>
      </header>
      <div className={panes ? 'g-scroll' : undefined}>
        {items.length === 0 ? (
          <p className="g-note">The replay has not reached the first request yet.</p>
        ) : (
          <ol className="g-list">
            {visible.map((it) => {
              const kind = kindOf.get(it.stepId) ?? 'scope';
              return (
                <li key={it.key}>
                  <button type="button" className="g-ev" data-kind={it.kind} onClick={() => onOpenStep(it.stepId)}>
                    <time>T+{formatMs(it.atMs)}</time>
                    {it.kind === 'finding' ? (
                      <span className="g-ev-dia" style={{ background: SEVERITY_COLOR[it.severity ?? 'low'] }} aria-hidden="true" />
                    ) : (
                      <span
                        className="g-ev-dot"
                        style={it.kind === 'start' ? { boxShadow: `inset 0 0 0 1.5px ${KIND_COLOR[kind]}` } : { background: KIND_COLOR[kind] }}
                        aria-hidden="true"
                      />
                    )}
                    <span className="g-ev-t">
                      <span className="g-sr">
                        {it.kind === 'finding' ? `${it.severity} finding: ` : it.kind === 'start' ? `${KIND_LABEL[kind]} started: ` : `${KIND_LABEL[kind]} done: `}
                      </span>
                      <Rich text={it.text} />
                      {it.kind === 'end' && it.status === 'error' && <span className="g-ev-err"> · failed</span>}
                    </span>
                  </button>
                </li>
              );
            })}
          </ol>
        )}
      </div>
      {!panes && items.length > visible.length && (
        <button type="button" className="g-btn g-more" onClick={() => setShown((n) => n + PAGE * 2)}>
          Show {Math.min(PAGE * 2, items.length - visible.length)} more
        </button>
      )}
    </section>
  );
});

const SPEED_SHORT: Record<number, string> = { 1: 'Real', 0.25: '1/4', 0.1: '1/10', 0.025: '1/40', 0.01: '1/100' };

export function PlaybackBar({ scan, playback }: { scan: ScanRecord; playback: Playback }) {
  const { playhead, playing, following, speed } = playback;
  const duration = Math.max(1, scan.durationMs);
  const live = scan.status === 'running';
  // Following a running scan counts as playing: the button pauses it.
  const moving = playing || following;
  const progress = `${Math.min(100, (playhead / duration) * 100).toFixed(3)}%`;
  return (
    <section className="g-play" aria-label="Replay">
      <div className="g-play-b">
        <button type="button" className="g-icon-b" aria-label={moving ? 'Pause' : 'Play'} title={moving ? 'Pause' : 'Play'} onClick={playback.toggle}>
          {moving ? <PauseLinear size={24} aria-hidden="true" /> : <PlayLinear size={24} aria-hidden="true" />}
        </button>
        <button type="button" className="g-icon-b" aria-label="Replay from the start" title="From the start" onClick={playback.restart}>
          <RestartLinear size={20} aria-hidden="true" />
        </button>
      </div>
      <div className="g-speeds" role="group" aria-label="Replay speed">
        {SPEEDS.map((s) => (
          <button
            key={s}
            type="button"
            aria-pressed={!following && speed === s}
            aria-label={speedLabel(s)}
            disabled={following}
            title={following ? 'A running scan is shown in real time. Speeds apply to replays.' : undefined}
            onClick={() => playback.setSpeed(s)}
          >
            {SPEED_SHORT[s]}
          </button>
        ))}
      </div>
      <div className="g-scrub">
        <div className="g-scrub-meta">
          <span>
            {following ? (
              <span className="g-live">● Following the scan as it runs</span>
            ) : live ? (
              <>{playing ? speedLabel(speed) : 'Paused'} · the scan is still running</>
            ) : (
              <>
                {speedLabel(speed)} · the real scan took <span className="g-num">{formatMs(scan.durationMs)}</span>
              </>
            )}
          </span>
          {live && !following && (
            <button type="button" className="g-linkish" onClick={playback.follow}>
              Back to live
            </button>
          )}
        </div>
        <div className="g-track">
          <span className="g-ticks" aria-hidden="true">
            {scan.findings.map((f) => (
              <span
                key={f.id}
                className="g-tick"
                data-sev={f.severity}
                data-past={f.atMs <= playhead || undefined}
                style={{ left: `${Math.min(100, (f.atMs / duration) * 100)}%` }}
              />
            ))}
          </span>
          <input
            type="range"
            className="g-range"
            min={0}
            max={duration}
            step="any"
            value={Math.min(playhead, duration)}
            style={{ '--progress': progress } as CSSProperties}
            aria-label="Position in the scan"
            aria-valuetext={`T+${formatMs(playhead)} of ${formatMs(scan.durationMs)}`}
            onChange={(e) => playback.seek(Number(e.currentTarget.value))}
          />
        </div>
      </div>
      <div className="g-play-clock">
        <span className="g-big">T+{formatClock(Math.min(playhead, duration))}</span>
        <span className="g-small">of {formatMs(scan.durationMs)}</span>
      </div>
    </section>
  );
}
