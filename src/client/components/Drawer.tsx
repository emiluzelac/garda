import { type FormEvent, type MouseEvent, useEffect, useId, useRef, useState } from 'react';
import { type AcceptedFinding, MAX_REASON, MIN_REASON } from '../../core/accepted.ts';
import type { Finding, ScanRecord, Step } from '../../core/types.ts';
import { CheckBadge, SeverityBadge, StateBadge } from '../icons.tsx';
import { KIND_COLOR } from '../palette.ts';
import { Rich } from '../text.tsx';
import { CloseButton } from './Modal.tsx';
import { formatMs, KIND_LABEL, type Layout, stepStatusAt } from '../timeline.ts';

export type DrawerTarget = { kind: 'finding'; id: string } | { kind: 'step'; id: string };

interface DrawerProps {
  scan: ScanRecord | null;
  layout: Layout | null;
  target: DrawerTarget | null;
  /** Milliseconds of the scan shown so far: a step reads as it was at that moment of a replay. */
  playheadMs: number;
  /** Beside the trace on a wide screen: not modal, below the top bar. */
  docked: boolean;
  onClose: () => void;
  /** The accepted findings of this scan, by finding id. */
  accepted: ReadonlyMap<string, AcceptedFinding>;
  /** False while the scan is running or not stored: there is nothing yet for a decision to hold on to. */
  canDecide: boolean;
  onAccept: (findingId: string, reason: string) => Promise<void>;
  onReopen: (key: string) => Promise<void>;
}

interface DecisionProps {
  finding: Finding;
  accepted: AcceptedFinding | null;
  canDecide: boolean;
  onAccept: (findingId: string, reason: string) => Promise<void>;
  onReopen: (key: string) => Promise<void>;
}

/**
 * Accepting a finding: a person read it and decided to live with it, and says why. It then stops
 * counting as open here and in later scans of the same thing, and stays listed with the reason.
 */
function Decision({ finding, accepted, canDecide, onAccept, onReopen }: DecisionProps) {
  const [writing, setWriting] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fieldId = useId();

  const run = (work: Promise<void>) => {
    setBusy(true);
    setError(null);
    work.then(
      () => {
        setBusy(false);
        setWriting(false);
        setReason('');
      },
      (err: unknown) => {
        setBusy(false);
        setError(err instanceof Error ? err.message : 'That did not work.');
      }
    );
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (reason.trim().length < MIN_REASON) {
      setError('Say why it is acceptable.');
      return;
    }
    run(onAccept(finding.id, reason));
  };

  if (accepted) {
    return (
      <section className="g-decide" data-accepted="">
        <h2>Accepted</h2>
        <p className="g-decide-why">{accepted.reason}</p>
        <p className="g-hint">
          Accepted {new Date(accepted.acceptedAt).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}. It is not
          counted as open in any scan of this target. It opens again by itself if its severity changes.
        </p>
        {error && (
          <p className="g-error" role="alert">
            {error}
          </p>
        )}
        <div className="g-decide-b">
          <button type="button" className="g-btn" data-size="sm" disabled={busy} onClick={() => run(onReopen(accepted.key))}>
            Reopen
          </button>
        </div>
      </section>
    );
  }
  if (!canDecide) return null;
  if (!writing) {
    return (
      <section className="g-decide">
        <h2>Decision</h2>
        <div className="g-decide-b">
          <button type="button" className="g-btn" data-size="sm" onClick={() => setWriting(true)}>
            Accept this finding
          </button>
        </div>
      </section>
    );
  }
  return (
    <section className="g-decide">
      <h2>Decision</h2>
      <form className="g-decide-f" onSubmit={submit}>
        <label className="g-decide-l" htmlFor={fieldId}>
          Why is this acceptable?
        </label>
        <textarea
          id={fieldId}
          className="g-input g-textarea"
          rows={3}
          maxLength={MAX_REASON}
          required
          autoFocus
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          aria-describedby={`${fieldId}-n`}
        />
        <p id={`${fieldId}-n`} className="g-hint">
          The reason is kept and shown with the finding. Later scans of this target keep it accepted until its severity changes or you reopen it.
        </p>
        {error && (
          <p className="g-error" role="alert">
            {error}
          </p>
        )}
        <div className="g-decide-b">
          <button type="submit" className="g-btn" data-size="sm" data-primary="" disabled={busy}>
            Accept
          </button>
          <button
            type="button"
            className="g-btn"
            data-size="sm"
            data-quiet=""
            disabled={busy}
            onClick={() => {
              setWriting(false);
              setError(null);
            }}
          >
            Cancel
          </button>
        </div>
      </form>
    </section>
  );
}

/** The steps from the scan's start down to this one: how Garda got there. */
function lineage(scan: ScanRecord, stepId: string): Step[] {
  const byId = new Map(scan.steps.map((s) => [s.id, s]));
  const chain: Step[] = [];
  let cur = byId.get(stepId);
  while (cur && chain.length < 64) {
    chain.unshift(cur);
    cur = cur.parentId ? byId.get(cur.parentId) : undefined;
  }
  return chain;
}

const STATUS_WORD: Record<Step['status'], { state: 'ok' | 'watch' | 'problem' | 'nodata'; word: string }> = {
  running: { state: 'watch', word: 'IN FLIGHT' },
  ok: { state: 'ok', word: 'OK' },
  finding: { state: 'problem', word: 'FINDING' },
  skipped: { state: 'nodata', word: 'SKIPPED' },
  error: { state: 'problem', word: 'ERROR' },
};

function Chain({ scan, stepId }: { scan: ScanRecord; stepId: string }) {
  const steps = lineage(scan, stepId);
  return (
    <section>
      <h2>How Garda got here</h2>
      <ol className="g-chain">
        {steps.map((s) => (
          <li key={s.id}>
            <span>T+{formatMs(s.startMs)}</span>
            <span className="g-chain-k" style={{ color: KIND_COLOR[s.kind] }}>
              {KIND_LABEL[s.kind]}
            </span>
            <span>{s.label}</span>
          </li>
        ))}
      </ol>
    </section>
  );
}

function FindingBody({ scan, finding, titleId, decision }: { scan: ScanRecord; finding: Finding; titleId: string; decision: Omit<DecisionProps, 'finding'> }) {
  return (
    <>
      <div className="g-drawer-h">
        <div className="g-drawer-tags">
          <SeverityBadge severity={finding.severity} />
          {finding.confidence === 'likely' ? <StateBadge state="watch" word="LIKELY" /> : <StateBadge state="ok" word="CONFIRMED" />}
          {decision.accepted && <StateBadge state="nodata" word="ACCEPTED" />}
        </div>
      </div>
      <h1 id={titleId} className="g-drawer-title">
        <Rich text={finding.title} />
      </h1>
      {finding.description && (
        <section>
          <h2>What it is</h2>
          <p>
            <Rich text={finding.description} />
          </p>
        </section>
      )}
      {finding.evidence && (
        <section>
          <h2>Evidence</h2>
          <pre>{finding.evidence}</pre>
        </section>
      )}
      {finding.remediation && (
        <section>
          <h2>How to fix it</h2>
          <p>
            <Rich text={finding.remediation} />
          </p>
        </section>
      )}
      <Decision key={finding.id} finding={finding} {...decision} />
      <section>
        <h2>Details</h2>
        <dl className="g-dl">
          <div>
            <dt>Target</dt>
            <dd>{finding.target}</dd>
          </div>
          <div>
            <dt>Category</dt>
            <dd>{finding.category}</dd>
          </div>
          {finding.referenceId && (
            <div>
              <dt>Reference</dt>
              <dd>
                {finding.referenceUrl ? (
                  <a className="g-link" href={finding.referenceUrl} target="_blank" rel="noreferrer noopener">
                    {finding.referenceId}
                  </a>
                ) : (
                  finding.referenceId
                )}
              </dd>
            </div>
          )}
          {finding.cvss && (
            <div>
              <dt>CVSS {finding.cvss.version}</dt>
              <dd>
                <span className="g-num">{finding.cvss.score.toFixed(1)}</span> <span className="g-dim g-num">{finding.cvss.vector}</span>
              </dd>
            </div>
          )}
          <div>
            <dt>Found at</dt>
            <dd className="g-num">T+{formatMs(finding.atMs)}</dd>
          </div>
        </dl>
      </section>
      <Chain scan={scan} stepId={finding.stepId} />
    </>
  );
}

function StepBody({ scan, layout, step, playheadMs, titleId }: { scan: ScanRecord; layout: Layout | null; step: Step; playheadMs: number; titleId: string }) {
  const check = layout?.byId.get(step.id)?.check ?? null;
  const now = stepStatusAt(step, scan.findings, playheadMs);
  const ended = now !== 'running';
  const status = STATUS_WORD[now];
  return (
    <>
      <div className="g-drawer-h">
        <div className="g-drawer-tags">
          {check && ended ? <CheckBadge status={check.status} /> : <StateBadge state={status.state} word={status.word} />}
          <span className="g-chain-k" style={{ color: KIND_COLOR[step.kind] }}>
            {KIND_LABEL[step.kind]}
          </span>
        </div>
      </div>
      <h1 id={titleId} className="g-drawer-title">
        {check ? check.name : step.label}
      </h1>
      {check?.note && (
        <section>
          <h2>{check.status === 'not-checked' ? 'Why it could not be checked' : 'Result'}</h2>
          <p>{check.note}</p>
        </section>
      )}
      {/* A check's step carries its note as its detail too; it is shown once, above. */}
      {step.detail && step.detail !== check?.note && (
        <section>
          <h2>What happened</h2>
          <p>{step.detail}</p>
        </section>
      )}
      <section>
        <h2>Timing</h2>
        <dl className="g-dl">
          <div>
            <dt>Started</dt>
            <dd className="g-num">T+{formatMs(step.startMs)}</dd>
          </div>
          {ended && step.endMs !== null && step.endMs > step.startMs && (
            <>
              <div>
                <dt>Ended</dt>
                <dd className="g-num">T+{formatMs(step.endMs)}</dd>
              </div>
              <div>
                <dt>Took</dt>
                <dd className="g-num">{formatMs(step.endMs - step.startMs)}</dd>
              </div>
            </>
          )}
          {step.target && (
            <div>
              <dt>Target</dt>
              <dd>{step.target}</dd>
            </div>
          )}
          {check && (
            <div>
              <dt>Category</dt>
              <dd>{check.category}</dd>
            </div>
          )}
        </dl>
      </section>
      <Chain scan={scan} stepId={step.id} />
    </>
  );
}

/**
 * Finding and step details in a native dialog that slides in from the right (a sheet from the
 * bottom on phones). Beside the trace on wide screens it is docked and not modal: the trace stays
 * in view with the finding's path lit, and clicking another node there changes what it shows.
 * Elsewhere it is modal. Escape and the close button close it either way; a click outside closes
 * the modal one.
 */
export function Drawer({ scan, layout, target, playheadMs, docked, onClose, accepted, canDecide, onAccept, onReopen }: DrawerProps) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const finding = target?.kind === 'finding' ? scan?.findings.find((f) => f.id === target.id) : undefined;
  const step = target?.kind === 'step' ? scan?.steps.find((s) => s.id === target.id) : undefined;
  const open = Boolean(scan && (finding || step));

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      if (docked) d.show();
      else d.showModal();
    }
    if (!open && d.open) d.close();
  }, [open, docked]);

  // A docked dialog is not modal, so Escape is ours to handle; a modal dialog on top keeps it.
  useEffect(() => {
    if (!open || !docked) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented || document.querySelector('dialog:modal')) return;
      e.preventDefault();
      ref.current?.close();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, docked]);

  // closedby="any" does this where supported; the inner wrapper fills the dialog, so a click
  // that lands on the dialog itself came from the backdrop.
  const onBackdrop = (e: MouseEvent<HTMLDialogElement>) => {
    if (!docked && e.target === e.currentTarget) e.currentTarget.close();
  };

  return (
    <dialog
      ref={ref}
      className="g-drawer"
      aria-labelledby={titleId}
      data-sev={finding?.severity}
      data-docked={docked || undefined}
      onClose={onClose}
      onClick={onBackdrop}
      {...({ closedby: docked ? 'closerequest' : 'any' } as Record<string, string>)}
    >
      <div className="g-drawer-in">
        <CloseButton autoFocus />
        {scan && finding && (
          <FindingBody scan={scan} finding={finding} titleId={titleId} decision={{ accepted: accepted.get(finding.id) ?? null, canDecide, onAccept, onReopen }} />
        )}
        {scan && step && <StepBody scan={scan} layout={layout} step={step} playheadMs={playheadMs} titleId={titleId} />}
      </div>
    </dialog>
  );
}
