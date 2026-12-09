import {
  AddCircleBoldDuotone,
  ChevronUpDownBoldDuotone,
  DownloadMinimalisticBoldDuotone,
  LogoutBoldDuotone,
  MonitorBoldDuotone,
  ServerBoldDuotone,
  StopCircleBoldDuotone,
  TrashBinMinimalisticBoldDuotone,
} from '@emiluzelac/icona';
import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { applyScanEvent } from '../core/events.ts';
import { type Finding, type ScanRecord, type ScanSummary, summarizeScan } from '../core/types.ts';
import { type Backend, browserBackend, detectMode, type LiveMessage, serverBackend, session, type SessionInfo } from './backend.ts';
import { Canvas } from './components/Canvas.tsx';
import { Drawer, type DrawerTarget } from './components/Drawer.tsx';
import { ConfirmDialog } from './components/Modal.tsx';
import { NewScanDialog } from './components/NewScanDialog.tsx';
import { ActivityPanel, FindingsPanel, Kpis, PlaybackBar } from './components/Panels.tsx';
import { useClock, useMedia, usePlayback, useReducedMotion } from './hooks.ts';
import { Logo, Mark, StateBadge, StateIcon } from './icons.tsx';
import { activityAt, computeLayout, snapshotAt } from './timeline.ts';

type Gate = { phase: 'loading' } | { phase: 'sign-in'; info: SessionInfo } | { phase: 'ready'; backend: Backend } | { phase: 'error'; message: string };

export function App() {
  const [gate, setGate] = useState<Gate>({ phase: 'loading' });

  const enter = useCallback(async () => {
    try {
      const mode = await detectMode();
      if (mode === 'browser') {
        setGate({ phase: 'ready', backend: browserBackend() });
        return;
      }
      const info = await session.get();
      setGate(info.signedIn ? { phase: 'ready', backend: serverBackend() } : { phase: 'sign-in', info });
    } catch (err) {
      setGate({ phase: 'error', message: err instanceof Error ? err.message : String(err) });
    }
  }, []);

  useEffect(() => {
    void enter();
  }, [enter]);

  if (gate.phase === 'loading') return <main className="g-gate" aria-busy="true" />;
  if (gate.phase === 'error')
    return (
      <main className="g-gate">
        <GateBrand />
        <section className="g-panel g-gate-card" data-state="problem" aria-labelledby="g-gate-h">
          <header className="g-panel-h">
            <h1 id="g-gate-h" className="g-ptitle">
              Cannot reach the server
            </h1>
          </header>
          <p className="g-copy">{gate.message}</p>
          <button type="button" className="g-btn" onClick={() => void enter()}>
            Try again
          </button>
        </section>
      </main>
    );
  if (gate.phase === 'sign-in') return <SignIn info={gate.info} onDone={() => void enter()} />;
  return (
    <Explorer
      backend={gate.backend}
      onSignOut={
        gate.backend.mode === 'server'
          ? async () => {
              await session.logout().catch(() => undefined);
              void enter();
            }
          : undefined
      }
    />
  );
}

// ---------------------------------------------------------------------------------------------

function SignIn({ info, onDone }: { info: SessionInfo; onDone: () => void }) {
  const setup = info.setup === 'needed';
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const passcode = String(form.get('passcode') ?? '');
    setError(null);
    if (setup && passcode !== String(form.get('confirm') ?? '')) {
      setError('The two passcodes differ.');
      return;
    }
    setBusy(true);
    try {
      if (setup) await session.setup(String(form.get('setupCode') ?? '').trim(), passcode);
      else await session.login(passcode);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="g-gate">
      <GateBrand />
      <section className="g-panel g-gate-card" aria-labelledby="g-gate-h">
        <header className="g-panel-h">
          <h1 id="g-gate-h" className="g-ptitle">
            {setup ? 'Set up this server' : 'Sign in'}
          </h1>
        </header>
        <form className="g-form" onSubmit={submit}>
          {setup && <p className="g-copy">The setup code is printed in the server’s log the first time it starts. It works once.</p>}
          {setup && (
            <div className="g-field">
              <label htmlFor="g-setup" className="g-sr">
                Setup code
              </label>
              <input id="g-setup" name="setupCode" className="g-input g-num" required autoComplete="one-time-code" placeholder="Setup code" autoFocus spellCheck={false} />
            </div>
          )}
          <div className="g-field">
            <label htmlFor="g-pass" className="g-sr">
              {setup ? 'Choose a passcode' : 'Passcode'}
            </label>
            <input
              id="g-pass"
              name="passcode"
              type="password"
              className="g-input"
              required
              minLength={setup ? 10 : 1}
              placeholder={setup ? 'Choose a passcode, 10 characters or more' : 'Passcode'}
              autoComplete={setup ? 'new-password' : 'current-password'}
              autoFocus={!setup}
            />
          </div>
          {setup && (
            <div className="g-field">
              <label htmlFor="g-confirm" className="g-sr">
                The same passcode again
              </label>
              <input id="g-confirm" name="confirm" type="password" className="g-input" required minLength={10} placeholder="The same passcode again" autoComplete="new-password" />
            </div>
          )}
          {error && (
            <p className="g-error" role="alert">
              <StateIcon state="problem" size={16} />
              <span>{error}</span>
            </p>
          )}
          <button type="submit" className="g-btn" data-primary="" data-size="lg" disabled={busy}>
            {busy ? 'Signing in…' : setup ? 'Save and sign in' : 'Sign in'}
          </button>
        </form>
      </section>
    </main>
  );
}

function GateBrand() {
  return (
    <div className="g-gate-brand">
      <span className="g-brand">
        <Logo />
      </span>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------

function hashScanId(): string | null {
  const m = /(?:^#|&)scan=([^&]+)/.exec(location.hash);
  return m ? decodeURIComponent(m[1]) : null;
}

const TYPE_WORD: Record<ScanSummary['sourceType'], string> = {
  web: 'Website',
  dependencies: 'Dependencies',
  package: 'Package',
  github: 'Repository',
  dns: 'DNS',
  advisories: 'Advisories',
  agent: 'Machine',
};

function pickerLabel(s: ScanSummary): string {
  const when = new Date(s.startedAt).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  const state = s.status === 'running' ? ' · running' : s.status === 'failed' ? ' · failed' : '';
  return `${s.title} · ${TYPE_WORD[s.sourceType]} · ${when}${state}`;
}

function Explorer({ backend, onSignOut }: { backend: Backend; onSignOut?: () => void }) {
  const [summaries, setSummaries] = useState<ScanSummary[] | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(hashScanId);
  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [missing, setMissing] = useState(false);
  const [connection, setConnection] = useState<'live' | 'reconnecting'>('live');
  const [drawer, setDrawer] = useState<DrawerTarget | null>(null);
  const [selectedStepId, setSelectedStepId] = useState<string | null>(null);
  const [newOpen, setNewOpen] = useState(false);
  const [deleting, setDeleting] = useState<{ busy: boolean; error: string | null } | null>(null);

  const reducedMotion = useReducedMotion();
  const panes = useMedia('(min-width: 1100px) and (min-height: 700px)');
  const clock = useClock();

  /** Scans running right now, as their events arrive. */
  const live = useRef(new Map<string, ScanRecord>());
  const selectedRef = useRef(selectedId);
  selectedRef.current = selectedId;

  // The list, then the live stream.
  useEffect(() => {
    let stop = false;
    backend
      .list()
      .then((list) => {
        if (stop) return;
        setSummaries(list);
        setSelectedId((cur) => cur ?? list[0]?.id ?? null);
      })
      .catch(() => !stop && setSummaries([]));

    const upsert = (summary: ScanSummary) =>
      setSummaries((cur) => {
        const rest = (cur ?? []).filter((s) => s.id !== summary.id);
        return [summary, ...rest].sort((a, b) => b.startedAt.localeCompare(a.startedAt));
      });

    const unsubscribe = backend.subscribe((msg: LiveMessage) => {
      switch (msg.type) {
        case 'connection':
          setConnection(msg.state);
          break;
        case 'hello':
          for (const rec of msg.running) {
            live.current.set(rec.id, rec);
            upsert(summarizeScan(rec));
            if (rec.id === selectedRef.current) setScan(rec);
          }
          break;
        case 'scan-events': {
          let rec = live.current.get(msg.scanId) ?? null;
          for (const e of msg.events) rec = applyScanEvent(rec, e);
          if (!rec) break;
          const isNew = !live.current.has(msg.scanId);
          live.current.set(msg.scanId, rec);
          if (isNew) upsert(summarizeScan(rec));
          if (msg.scanId === selectedRef.current) setScan(rec);
          break;
        }
        case 'scan-saved':
          live.current.delete(msg.summary.id);
          upsert(msg.summary);
          if (msg.summary.id === selectedRef.current)
            void backend.get(msg.summary.id).then((rec) => {
              if (rec && rec.id === selectedRef.current) setScan(rec);
            });
          break;
        case 'scan-deleted':
          live.current.delete(msg.scanId);
          setSummaries((cur) => (cur ?? []).filter((s) => s.id !== msg.scanId));
          if (msg.scanId === selectedRef.current) setSelectedId(null);
          break;
        default:
          break;
      }
    });
    return () => {
      stop = true;
      unsubscribe();
    };
  }, [backend]);

  // Load the selected scan; keep the address shareable.
  useEffect(() => {
    setDrawer(null);
    setSelectedStepId(null);
    setMissing(false);
    if (!selectedId) {
      setScan(null);
      if (location.hash) history.replaceState(null, '', location.pathname + location.search);
      return;
    }
    history.replaceState(null, '', `#scan=${encodeURIComponent(selectedId)}`);
    const running = live.current.get(selectedId);
    if (running) {
      setScan(running);
      return;
    }
    let stop = false;
    backend.get(selectedId).then(
      (rec) => {
        if (stop) return;
        if (rec) setScan(rec);
        else {
          setScan(null);
          setMissing(true);
        }
      },
      () => !stop && setMissing(true)
    );
    return () => {
      stop = true;
    };
  }, [backend, selectedId]);

  // Fall back to the newest scan when the selected one is gone.
  useEffect(() => {
    if (!selectedId && summaries && summaries.length > 0) setSelectedId(summaries[0].id);
  }, [selectedId, summaries]);

  useEffect(() => {
    const onHash = () => {
      const id = hashScanId();
      if (id && id !== selectedRef.current) setSelectedId(id);
    };
    addEventListener('hashchange', onHash);
    return () => removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    document.title = scan ? `${scan.title} · Garda` : 'Garda';
  }, [scan]);

  const layout = useMemo(() => (scan ? computeLayout(scan) : null), [scan]);
  const playback = usePlayback(scan, reducedMotion);
  const snapshot = useMemo(() => (scan ? snapshotAt(scan, playback.playhead) : null), [scan, playback.playhead]);

  // The rail re-renders when something new crosses the playhead, not on every frame.
  const findingsKey = snapshot ? `${scan?.id}:${snapshot.findings.length}` : '';
  const findings = useMemo(() => snapshot?.findings ?? [], [findingsKey]); // eslint-disable-line react-hooks/exhaustive-deps
  const activityKey = snapshot ? `${scan?.id}:${snapshot.done}:${snapshot.running}:${snapshot.findings.length}:${scan?.steps.length}` : '';
  const activity = useMemo(() => (scan && snapshot ? activityAt(scan, snapshot.playheadMs, panes ? 60 : 40) : []), [activityKey, panes]); // eslint-disable-line react-hooks/exhaustive-deps

  const openFinding = useCallback((f: Finding) => {
    setSelectedStepId(f.stepId);
    setDrawer({ kind: 'finding', id: f.id });
  }, []);
  const openStep = useCallback(
    (stepId: string) => {
      setSelectedStepId(stepId);
      const node = layout?.byId.get(stepId);
      const worst = node?.findings[0];
      setDrawer(worst ? { kind: 'finding', id: worst.id } : { kind: 'step', id: stepId });
    },
    [layout]
  );

  const started = useCallback((id: string) => {
    setNewOpen(false);
    setSelectedId(id);
  }, []);

  const download = () => {
    if (!scan) return;
    const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `garda-${scan.id}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };

  const remove = async () => {
    if (!scan) return;
    setDeleting({ busy: true, error: null });
    try {
      await backend.remove(scan.id);
      setDeleting(null);
      setSelectedId(null);
    } catch (err) {
      setDeleting({ busy: false, error: err instanceof Error ? err.message : String(err) });
    }
  };

  const running = scan?.status === 'running';
  const heroState = snapshot && (snapshot.severity.critical + snapshot.severity.high > 0 ? 'problem' : snapshot.severity.medium > 0 ? 'watch' : undefined);

  return (
    <div className="g-app">
      <header className="g-top">
        <div className="g-top-l">
          <div className="g-picker">
            <label htmlFor="g-scan-picker" className="g-sr">
              Scan
            </label>
            <span className="g-select-wrap">
              <select
                id="g-scan-picker"
                className="g-select"
                value={selectedId ?? ''}
                onChange={(e) => setSelectedId(e.currentTarget.value || null)}
                disabled={!summaries || summaries.length === 0}
              >
                {(!summaries || summaries.length === 0) && <option value="">No scans yet</option>}
                {summaries?.map((s) => (
                  <option key={s.id} value={s.id}>
                    {pickerLabel(s)}
                  </option>
                ))}
              </select>
              <span className="g-chev" aria-hidden="true">
                <ChevronUpDownBoldDuotone size={16} />
              </span>
            </span>
          </div>
          <button type="button" className="g-btn" data-primary="" onClick={() => setNewOpen(true)}>
            <AddCircleBoldDuotone size={20} aria-hidden="true" />
            New scan
          </button>
        </div>
        <div className="g-brand">
          <Logo />
        </div>
        <div className="g-top-r">
          <span className="g-mode">
            {backend.mode === 'server' ? (
              <ServerBoldDuotone size={16} className="g-icon" aria-hidden="true" />
            ) : (
              <MonitorBoldDuotone size={16} className="g-icon" aria-hidden="true" />
            )}
            {backend.mode === 'server' ? 'Self-hosted' : 'In this browser'}
          </span>
          {connection === 'live' ? <span className="g-live">● LIVE</span> : <span className="g-replay">RECONNECTING</span>}
          <span className="g-clock">
            <time dateTime={clock.toISOString()}>{clock.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}</time>
          </span>
          {onSignOut && (
            <button type="button" className="g-icon-b" aria-label="Sign out" title="Sign out" onClick={onSignOut}>
              <LogoutBoldDuotone size={20} aria-hidden="true" />
            </button>
          )}
        </div>
      </header>

      {scan && snapshot && layout ? (
        <>
          <Kpis scan={scan} snapshot={snapshot} />
          <section className="g-panel g-hero" data-state={heroState} aria-labelledby="g-hero-h">
            <header className="g-panel-h">
              <span className="g-pnum">01</span>
              <h1 id="g-hero-h" className="g-ptitle">
                Trace
              </h1>
              <span className="g-role" title={scan.sourceTarget}>
                {scan.sourceTarget && scan.sourceTarget !== scan.title ? `${scan.title} · ${scan.sourceTarget}` : scan.title}
              </span>
              <span className="g-spacer" />
              {running ? (
                <StateBadge state="watch" word="RUNNING" />
              ) : scan.status === 'failed' ? (
                <StateBadge state="problem" word="FAILED" />
              ) : (
                <StateBadge state="ok" word="FINISHED" />
              )}
              <span className="g-tools">
                {running && (
                  <button type="button" className="g-icon-b" aria-label="Stop this scan" title="Stop" onClick={() => void backend.cancel(scan.id)}>
                    <StopCircleBoldDuotone size={20} aria-hidden="true" />
                  </button>
                )}
                <button type="button" className="g-icon-b" aria-label="Download this scan as JSON" title="Download JSON" onClick={download} disabled={running}>
                  <DownloadMinimalisticBoldDuotone size={20} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="g-icon-b"
                  data-danger=""
                  aria-label="Delete this scan"
                  title="Delete"
                  onClick={() => setDeleting({ busy: false, error: null })}
                  disabled={running}
                >
                  <TrashBinMinimalisticBoldDuotone size={20} aria-hidden="true" />
                </button>
              </span>
            </header>
            {scan.status === 'failed' && scan.error && <p className="g-note g-fail">{scan.error}</p>}
            <Canvas
              scan={scan}
              layout={layout}
              snapshot={snapshot}
              speed={playback.following ? 1 : playback.speed}
              reducedMotion={reducedMotion}
              selectedStepId={selectedStepId}
              onSelectStep={openStep}
            />
          </section>
          <PlaybackBar scan={scan} playback={playback} />
          <aside className="g-rail">
            <FindingsPanel findings={findings} total={scan.findings.length} panes={panes} selectedId={drawer?.kind === 'finding' ? drawer.id : null} onOpen={openFinding} />
            <ActivityPanel items={activity} scan={scan} panes={panes} onOpenStep={openStep} />
          </aside>
        </>
      ) : (
        <section className="g-panel g-hero g-hero-empty" aria-labelledby="g-empty-h">
          <div className="g-empty">
            {summaries === null ? (
              <p>Loading scans…</p>
            ) : missing ? (
              <>
                <h2 id="g-empty-h">That scan is not here</h2>
                <p>It may have been deleted, or it was saved on another Garda server.</p>
              </>
            ) : summaries.length === 0 ? (
              <>
                <Mark size={72} />
                <h2 id="g-empty-h">Run your first scan</h2>
                <p>
                  {backend.mode === 'server'
                    ? 'Scan a website, a lockfile, a package, a GitHub repository, a domain’s DNS, or a machine with the agent. Every request Garda makes is drawn as it happens.'
                    : 'Scan a lockfile, a package, a GitHub repository or a domain’s DNS, right here in your browser. Nothing goes to a Garda server; every request is drawn as it happens.'}
                </p>
                <button type="button" className="g-btn" data-primary="" data-size="lg" onClick={() => setNewOpen(true)}>
                  <AddCircleBoldDuotone size={20} aria-hidden="true" />
                  New scan
                </button>
              </>
            ) : (
              <p>Loading the scan…</p>
            )}
          </div>
        </section>
      )}
      <Drawer scan={scan} layout={layout} target={drawer} onClose={() => setDrawer(null)} />
      <NewScanDialog open={newOpen} backend={backend} onClose={() => setNewOpen(false)} onStarted={started} />
      <ConfirmDialog
        open={deleting !== null}
        title="Delete this scan?"
        body={
          <>
            <strong>{scan?.title}</strong> and its trace are removed {backend.mode === 'server' ? 'from this server' : 'from this browser'}. Download it first if you may want it
            back.
          </>
        }
        confirmWord="Delete"
        busy={deleting?.busy}
        error={deleting?.error}
        onConfirm={() => void remove()}
        onClose={() => setDeleting(null)}
      />
    </div>
  );
}
