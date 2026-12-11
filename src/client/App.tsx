import {
  AddCircleLinear,
  BookMinimalisticLinear,
  ChevronUpDownLinear,
  DownloadMinimalisticLinear,
  LogoutLinear,
  MonitorBoldDuotone,
  ServerBoldDuotone,
  StopCircleLinear,
  TrashBinMinimalisticLinear,
} from '@emiluzelac/icona';
import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { applyScanEvent } from '../core/events.ts';
import type { ScanRequest } from '../core/requests.ts';
import { describeAddress, downloadName, isAppPath, requestFromAddress, resolveAddress, scanAddress } from '../core/routes.ts';
import { AUTHOR, AUTHOR_URL, DESCRIPTION, HOME_TITLE, REPO_URL } from '../core/site.ts';
import { type Finding, type ScanRecord, type ScanSummary, type Severity, summarizeScan } from '../core/types.ts';
import { type AcceptedFinding, acceptedIn } from '../core/accepted.ts';
import { type Backend, browserBackend, detectMode, type LiveMessage, serverBackend, session, type SessionInfo } from './backend.ts';
import { Canvas } from './components/Canvas.tsx';
import { GithubMark } from './GithubMark.tsx';
import { Drawer, type DrawerTarget } from './components/Drawer.tsx';
import { ConfirmDialog } from './components/Modal.tsx';
import { NewScanDialog } from './components/NewScanDialog.tsx';
import { ActivityPanel, FindingsPanel, Kpis, PlaybackBar } from './components/Panels.tsx';
import { useClock, useMedia, usePlayback, useReducedMotion } from './hooks.ts';
import { Logo, Mark, StateBadge, StateIcon } from './icons.tsx';
import { activityAt, computeLayout, foundOrder, snapshotAt } from './timeline.ts';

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
              maxLength={200}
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
              <input
                id="g-confirm"
                name="confirm"
                type="password"
                className="g-input"
                required
                minLength={10}
                maxLength={200}
                placeholder="The same passcode again"
                autoComplete="new-password"
              />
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

const TYPE_WORD: Record<ScanSummary['sourceType'], string> = {
  web: 'Website',
  dependencies: 'Lockfile',
  package: 'Package',
  github: 'Repository',
  dns: 'Domain',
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
  /** Why the saved scans could not be listed, when they could not. */
  const [listError, setListError] = useState<string | null>(null);
  /** Scans this browser finished but could not store, with the reason. */
  const [unsaved, setUnsaved] = useState<ReadonlyMap<string, string>>(new Map());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  /** An address that names no scan here, kept as typed so it can offer to run that scan. */
  const [unmatched, setUnmatched] = useState<string | null>(null);
  const [scanNow, setScanNow] = useState<{ busy: boolean; error: string | null }>({ busy: false, error: null });
  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [missing, setMissing] = useState(false);
  const [connection, setConnection] = useState<'live' | 'reconnecting'>('live');
  const [drawer, setDrawer] = useState<DrawerTarget | null>(null);
  const [selectedStepId, setSelectedStepId] = useState<string | null>(null);
  const [newOpen, setNewOpen] = useState(false);
  /** The step behind the finding card under the pointer or keyboard focus: its path lights up in the trace. */
  const [railHover, setRailHover] = useState<string | null>(null);
  /** The rail lists findings as they are found while a scan plays out, and worst first once it has ended. */
  const [order, setOrder] = useState<'found' | 'worst'>('worst');
  const [deleting, setDeleting] = useState<{ busy: boolean; error: string | null } | null>(null);
  /** Every finding someone accepted, here or in an earlier scan of the same thing. */
  const [accepted, setAccepted] = useState<AcceptedFinding[]>([]);

  const reducedMotion = useReducedMotion();
  const panes = useMedia('(min-width: 1100px) and (min-height: 700px)');
  const clock = useClock();

  /** Scans running right now, as their events arrive, and finished ones the browser could not store. */
  const live = useRef(new Map<string, ScanRecord>());
  const selectedRef = useRef(selectedId);
  selectedRef.current = selectedId;
  const summariesRef = useRef(summaries);
  summariesRef.current = summaries;
  /** True when the next change of scan came from the person, so it gets its own history entry. */
  const pushNext = useRef(false);

  /** Points the explorer at the scan the address bar names. */
  const followAddress = useCallback((list: ScanSummary[]) => {
    const path = location.pathname;
    if (path === '/' || !isAppPath(path)) {
      setUnmatched(null);
      setSelectedId(list[0]?.id ?? null);
      return;
    }
    const hit = resolveAddress(path, location.search, list);
    setUnmatched(hit ? null : path);
    setSelectedId(hit?.id ?? null);
  }, []);

  const select = useCallback((id: string | null) => {
    pushNext.current = true;
    setUnmatched(null);
    setSelectedId(id);
  }, []);

  // The list, then the live stream.
  useEffect(() => {
    let stop = false;
    backend
      .list()
      .then((list) => {
        if (stop) return;
        setSummaries(list);
        followAddress(list);
      })
      .catch((err: unknown) => {
        if (stop) return;
        setSummaries([]);
        setListError(err instanceof Error ? err.message : String(err));
      });

    const upsert = (summary: ScanSummary) =>
      setSummaries((cur) => {
        const rest = (cur ?? []).filter((s) => s.id !== summary.id);
        return [summary, ...rest].sort((a, b) => b.startedAt.localeCompare(a.startedAt));
      });

    const loadAccepted = () =>
      backend.accepted().then(
        (list) => {
          if (!stop) setAccepted(list);
        },
        () => undefined // the findings then read as open, which is the safe way to be wrong
      );
    void loadAccepted();

    const unsubscribe = backend.subscribe((msg: LiveMessage) => {
      switch (msg.type) {
        case 'accepted-changed':
          void loadAccepted();
          break;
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
        case 'scan-unsaved':
          live.current.set(msg.scan.id, msg.scan);
          upsert(summarizeScan(msg.scan));
          setUnsaved((cur) => new Map(cur).set(msg.scan.id, msg.error));
          if (msg.scan.id === selectedRef.current) setScan(msg.scan);
          break;
        case 'scan-deleted':
          live.current.delete(msg.scanId);
          setUnsaved((cur) => {
            if (!cur.has(msg.scanId)) return cur;
            const next = new Map(cur);
            next.delete(msg.scanId);
            return next;
          });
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
  }, [backend, followAddress]);

  // Load the selected scan.
  useEffect(() => {
    setDrawer(null);
    setSelectedStepId(null);
    setRailHover(null);
    setMissing(false);
    if (!selectedId) {
      setScan(null);
      return;
    }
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
    if (!selectedId && !unmatched && summaries && summaries.length > 0) setSelectedId(summaries[0].id);
  }, [selectedId, unmatched, summaries]);

  // The address names the scan on screen: /npm/express@5.1.0, and ?run=N for an earlier run.
  useEffect(() => {
    if (!summaries || unmatched) return;
    const current = selectedId ? summaries.find((s) => s.id === selectedId) : undefined;
    if (selectedId && !current) return; // just started; its address follows once it is listed
    const want = current ? scanAddress(current, summaries) : '/';
    const push = pushNext.current;
    pushNext.current = false;
    // A new run of something already on screen keeps its address: the newest scan owns it.
    if (want !== location.pathname + location.search) history[push ? 'pushState' : 'replaceState'](null, '', want);
  }, [selectedId, unmatched, summaries]);

  // Back and forward move between scans.
  useEffect(() => {
    const onPop = () => {
      pushNext.current = false;
      if (summariesRef.current) followAddress(summariesRef.current);
    };
    addEventListener('popstate', onPop);
    return () => removeEventListener('popstate', onPop);
  }, [followAddress]);

  useEffect(() => {
    document.title = scan ? `${scan.title} · Garda` : HOME_TITLE;
  }, [scan]);

  const layout = useMemo(() => (scan ? computeLayout(scan) : null), [scan]);
  /** What found each finding: the request or lookup its check hangs from. */
  const stepLabel = useCallback(
    (stepId: string) => {
      const step = layout?.byId.get(stepId)?.step;
      const parent = step?.parentId ? layout?.byId.get(step.parentId)?.step : undefined;
      return parent?.label ?? null;
    },
    [layout]
  );
  const playback = usePlayback(scan, reducedMotion);
  const playheadRef = useRef(playback.playhead);
  playheadRef.current = playback.playhead;
  const snapshot = useMemo(() => (scan ? snapshotAt(scan, playback.playhead) : null), [scan, playback.playhead]);

  // The rail re-renders when something new crosses the playhead, not on every frame.
  const findingsKey = snapshot ? `${scan?.id}:${snapshot.findings.length}` : '';
  const findings = useMemo(() => snapshot?.findings ?? [], [findingsKey]); // eslint-disable-line react-hooks/exhaustive-deps
  const activityKey = snapshot ? `${scan?.id}:${snapshot.done}:${snapshot.running}:${snapshot.findings.length}:${scan?.steps.length}` : '';
  const activity = useMemo(() => (scan && snapshot ? activityAt(scan, snapshot.playheadMs, panes ? 60 : 40) : []), [activityKey, panes]); // eslint-disable-line react-hooks/exhaustive-deps
  const checksKey = snapshot ? `${scan?.id}:${snapshot.checks.passed}:${snapshot.checks.failed}:${snapshot.checks.notChecked}:${scan?.checks.length}` : '';
  const checksReached = useMemo(() => (scan && snapshot ? scan.checks.filter((c) => c.atMs <= snapshot.playheadMs) : []), [checksKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const acceptedHere = useMemo(() => (scan ? acceptedIn(scan, accepted) : new Map<string, AcceptedFinding>()), [scan, accepted]);
  /** What is still open up to the playhead: an accepted finding is listed, not counted. */
  const open = useMemo(() => {
    const severity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    let acceptedCount = 0;
    for (const f of findings) {
      if (acceptedHere.has(f.id)) acceptedCount += 1;
      else severity[f.severity] += 1;
    }
    return { severity, count: findings.length - acceptedCount, accepted: acceptedCount };
  }, [findings, acceptedHere]);

  const running = scan?.status === 'running';
  /** The scan is playing out: live, or a replay short of its end. The line into the rail runs only then. */
  const inProgress = Boolean(scan) && (running || playback.following || playback.playhead < (scan?.durationMs ?? 0));

  // Newest first while it plays, worst first once it ends. The change animates where the browser
  // can (a view transition per card) and is announced once by the panel.
  const orderFor = useRef<string | null>(null);
  const orderRef = useRef(order);
  orderRef.current = order;
  const findingCount = findings.length;
  useEffect(() => {
    if (!scan) return;
    const want = inProgress ? 'found' : 'worst';
    if (orderFor.current !== scan.id) {
      orderFor.current = scan.id;
      setOrder(want);
      return;
    }
    if (want === orderRef.current) return;
    const apply = () => flushSync(() => setOrder(want));
    const list = document.querySelector<HTMLElement>('[data-findings-list]');
    type Transitioning = { startViewTransition?: (update: () => void) => { finished: Promise<void> } };
    const start = (list as (HTMLElement & Transitioning) | null)?.startViewTransition?.bind(list) ?? (document as Document & Transitioning).startViewTransition?.bind(document);
    if (reducedMotion || !list || !start || findingCount < 2 || findingCount > 120) {
      apply();
      return;
    }
    list.dataset.settling = '';
    start(apply).finished.finally(() => delete list.dataset.settling);
  }, [inProgress, scan?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const listed = useMemo(() => (order === 'found' ? [...findings].sort(foundOrder) : findings), [findings, order]);
  /** The finding found last, up to the playhead; the line follows it while the scan plays out. */
  const newest = useMemo(() => (inProgress && findings.length > 0 ? [...findings].sort(foundOrder)[0] : null), [findings, inProgress]);
  const drawerFinding = drawer?.kind === 'finding' ? (findings.find((f) => f.id === drawer.id) ?? null) : null;
  const focusFinding = drawerFinding ?? newest;
  const connector = useRef<SVGSVGElement | null>(null);
  const focusRef = useRef<{ id: string; on: boolean } | null>(null);
  focusRef.current = newest ? { id: newest.id, on: panes && drawer === null && inProgress && focusFinding === newest } : null;
  const onFocusPoint = useCallback((point: { x: number; y: number } | null) => {
    const svg = connector.current;
    if (!svg) return;
    const focus = focusRef.current;
    const card = point && focus?.on ? document.querySelector<HTMLElement>(`.g-row[data-finding="${CSS.escape(focus.id)}"]`) : null;
    const box = card?.closest('.g-scroll')?.getBoundingClientRect();
    const r = card?.getBoundingClientRect();
    if (!point || !r || !box || r.top < box.top - 4 || r.top + 24 > box.bottom) {
      svg.dataset.on = '';
      return;
    }
    const x2 = r.left - 1;
    const y2 = Math.min(r.bottom - 12, r.top + 22);
    const dx = Math.max(40, x2 - point.x);
    const d = `M ${point.x.toFixed(1)} ${point.y.toFixed(1)} C ${(point.x + dx * 0.55).toFixed(1)} ${point.y.toFixed(1)}, ${(x2 - dx * 0.45).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
    for (const path of svg.querySelectorAll('path')) path.setAttribute('d', d);
    const dot = svg.querySelector('circle');
    dot?.setAttribute('cx', x2.toFixed(1));
    dot?.setAttribute('cy', y2.toFixed(1));
    svg.dataset.lineTo = focus?.id ?? '';
    svg.dataset.on = 'true';
  }, []);

  /** Closing the drawer also lets go of the step it lit up, so the trace is whole again. */
  const closeDrawer = useCallback(() => {
    setDrawer(null);
    setSelectedStepId(null);
  }, []);
  // Going back before what the drawer shows (restart, scrubbing) closes it.
  const drawerAhead =
    drawer !== null &&
    scan !== null &&
    !(drawer.kind === 'finding'
      ? scan.findings.some((f) => f.id === drawer.id && f.atMs <= playback.playhead)
      : scan.steps.some((st) => st.id === drawer.id && st.startMs <= playback.playhead));
  useEffect(() => {
    if (drawerAhead) closeDrawer();
  }, [drawerAhead, closeDrawer]);
  const replay = { ...playback, restart: () => (closeDrawer(), playback.restart()) };

  const openFinding = useCallback((f: Finding) => {
    setSelectedStepId(f.stepId);
    setDrawer({ kind: 'finding', id: f.id });
  }, []);
  const openStep = useCallback(
    (stepId: string) => {
      setSelectedStepId(stepId);
      const node = layout?.byId.get(stepId);
      // During a replay, only what the replay has reached: a later finding would close the drawer at once.
      const worst = node?.findings.find((f) => f.atMs <= playheadRef.current);
      setDrawer(worst ? { kind: 'finding', id: worst.id } : { kind: 'step', id: stepId });
    },
    [layout]
  );

  const started = useCallback(
    (id: string) => {
      setNewOpen(false);
      select(id);
    },
    [select]
  );

  const unmatchedRequest: ScanRequest | null = unmatched ? requestFromAddress(unmatched) : null;
  // The advisory feed needs package versions from earlier scans to match against.
  const [inventoryVersions, setInventoryVersions] = useState<number | null>(null);
  const wantsInventory = unmatchedRequest?.type === 'advisories';
  useEffect(() => {
    if (!wantsInventory) return;
    let stop = false;
    backend.inventory().then(
      (size) => !stop && setInventoryVersions(size.versions),
      () => !stop && setInventoryVersions(0)
    );
    return () => {
      stop = true;
    };
  }, [backend, wantsInventory]);
  const canScanNow =
    unmatchedRequest !== null && (unmatchedRequest.type !== 'web' || backend.mode === 'server') && (unmatchedRequest.type !== 'advisories' || (inventoryVersions ?? 0) > 0);
  const runUnmatched = async () => {
    if (!unmatchedRequest) return;
    setScanNow({ busy: true, error: null });
    try {
      const id = await backend.start(unmatchedRequest);
      setScanNow({ busy: false, error: null });
      pushNext.current = false;
      setUnmatched(null);
      setSelectedId(id);
    } catch (err) {
      setScanNow({ busy: false, error: err instanceof Error ? err.message : String(err) });
    }
  };

  const download = () => {
    if (!scan) return;
    const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = downloadName(scan);
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };

  const remove = async () => {
    if (!scan) return;
    setDeleting({ busy: true, error: null });
    try {
      await backend.remove(scan.id);
      setDeleting(null);
      pushNext.current = false;
      setSelectedId(null);
    } catch (err) {
      setDeleting({ busy: false, error: err instanceof Error ? err.message : String(err) });
    }
  };

  const heroState = snapshot && (open.severity.critical + open.severity.high > 0 ? 'problem' : open.severity.medium > 0 ? 'watch' : undefined);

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
                onChange={(e) => select(e.currentTarget.value || null)}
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
                <ChevronUpDownLinear size={16} />
              </span>
            </span>
          </div>
          <button type="button" className="g-btn" data-primary="" onClick={() => setNewOpen(true)}>
            <AddCircleLinear size={20} aria-hidden="true" />
            New scan
          </button>
        </div>
        <div className="g-brand">
          <Logo />
        </div>
        <div className="g-top-r">
          <span className="g-mode" title={backend.mode === 'server' ? 'Self-hosted' : 'In this browser'}>
            {backend.mode === 'server' ? (
              <ServerBoldDuotone size={16} className="g-icon" aria-hidden="true" />
            ) : (
              <MonitorBoldDuotone size={16} className="g-icon" aria-hidden="true" />
            )}
            <span className="g-mode-t">{backend.mode === 'server' ? 'Self-hosted' : 'In this browser'}</span>
          </span>
          {connection === 'live' ? <span className="g-live">● LIVE</span> : <span className="g-replay">RECONNECTING</span>}
          <span className="g-clock">
            <time dateTime={clock.toISOString()}>{clock.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}</time>
          </span>
          <a className="g-icon-b" href="/docs" aria-label="Docs" title="Docs">
            <BookMinimalisticLinear size={20} aria-hidden="true" />
          </a>
          <a className="g-icon-b" href={REPO_URL} aria-label="Garda on GitHub" title="GitHub">
            <GithubMark size={18} />
          </a>
          {onSignOut && (
            <button type="button" className="g-icon-b" aria-label="Sign out" title="Sign out" onClick={onSignOut}>
              <LogoutLinear size={20} aria-hidden="true" />
            </button>
          )}
        </div>
      </header>

      {scan && snapshot && layout ? (
        <>
          <Kpis scan={scan} snapshot={snapshot} open={open} />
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
                    <StopCircleLinear size={20} aria-hidden="true" />
                  </button>
                )}
                <button type="button" className="g-icon-b" aria-label="Download this scan as JSON" title="Download JSON" onClick={download} disabled={running}>
                  <DownloadMinimalisticLinear size={20} aria-hidden="true" />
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
                  <TrashBinMinimalisticLinear size={20} aria-hidden="true" />
                </button>
              </span>
            </header>
            {scan.status === 'failed' && scan.error && <p className="g-note g-fail">{scan.error}</p>}
            {unsaved.has(scan.id) && (
              <p className="g-note g-fail" role="alert">
                {unsaved.get(scan.id)} The scan stays here until you leave or reload this page: download it to keep a copy.
              </p>
            )}
            <Canvas
              scan={scan}
              layout={layout}
              snapshot={snapshot}
              speed={playback.following ? 1 : playback.speed}
              reducedMotion={reducedMotion}
              selectedStepId={selectedStepId}
              onSelectStep={openStep}
              focusStepId={focusFinding?.stepId ?? null}
              hoverStepId={railHover}
              onFocusPoint={panes ? onFocusPoint : undefined}
            />
          </section>
          <PlaybackBar scan={scan} playback={replay} />
          {panes && (
            <svg ref={connector} className="g-connector" data-sev={newest?.severity} aria-hidden="true">
              <path className="g-connector-glow" />
              <path className="g-connector-line" />
              <circle r="3" />
            </svg>
          )}
          <aside className="g-rail">
            <FindingsPanel
              findings={listed}
              accepted={acceptedHere}
              total={scan.findings.length}
              order={order}
              panes={panes}
              selectedId={drawer?.kind === 'finding' ? drawer.id : null}
              focusId={panes && inProgress ? (newest?.id ?? null) : null}
              stepLabel={stepLabel}
              onOpen={openFinding}
              onHover={setRailHover}
            />
            <ActivityPanel items={activity} checks={checksReached} scan={scan} order={order} panes={panes} stepLabel={stepLabel} onOpenStep={openStep} onHover={setRailHover} />
          </aside>
        </>
      ) : (
        <section className="g-panel g-hero g-hero-empty" aria-labelledby="g-empty-h">
          <div className="g-empty">
            {summaries === null ? (
              <p>Loading scans…</p>
            ) : unmatched ? (
              <>
                <Mark size={72} />
                <h2 id="g-empty-h">No scan of {describeAddress(unmatched) ?? 'this address'} here yet</h2>
                <p>
                  {backend.mode === 'server'
                    ? 'This server has not scanned it, or the scan was deleted.'
                    : 'Scans stay in the browser that ran them, so an address from another browser opens empty here.'}
                </p>
                {scanNow.error && (
                  <p className="g-error" role="alert">
                    <StateIcon state="problem" size={16} />
                    <span>{scanNow.error}</span>
                  </p>
                )}
                <div className="g-empty-acts">
                  {canScanNow && (
                    <button type="button" className="g-btn" data-primary="" data-size="lg" onClick={() => void runUnmatched()} disabled={scanNow.busy}>
                      <AddCircleLinear size={20} aria-hidden="true" />
                      {scanNow.busy ? 'Starting…' : 'Scan it now'}
                    </button>
                  )}
                  {summaries.length > 0 && (
                    <button type="button" className="g-btn" data-size="lg" onClick={() => select(summaries[0].id)}>
                      Show the newest scan
                    </button>
                  )}
                </div>
              </>
            ) : listError && summaries.length === 0 ? (
              <>
                <h2 id="g-empty-h">Scans could not be loaded</h2>
                <p className="g-error" role="alert">
                  <StateIcon state="problem" size={16} />
                  <span>{listError}</span>
                </p>
                <button type="button" className="g-btn" data-primary="" data-size="lg" onClick={() => setNewOpen(true)}>
                  <AddCircleLinear size={20} aria-hidden="true" />
                  New scan
                </button>
              </>
            ) : missing ? (
              <>
                <h2 id="g-empty-h">That scan is not here</h2>
                <p>It may have been deleted, or it was saved on another Garda server.</p>
              </>
            ) : summaries.length === 0 ? (
              <>
                <Mark size={72} />
                <h2 id="g-empty-h">Run your first scan</h2>
                <p>{DESCRIPTION}</p>
                <button type="button" className="g-btn" data-primary="" data-size="lg" onClick={() => setNewOpen(true)}>
                  <AddCircleLinear size={20} aria-hidden="true" />
                  New scan
                </button>
              </>
            ) : (
              <p>Loading the scan…</p>
            )}
          </div>
        </section>
      )}
      <footer className="g-foot g-app-foot">
        © <time dateTime={String(clock.getFullYear())}>{clock.getFullYear()}</time> <a href={REPO_URL}>Garda</a> · An <a href={AUTHOR_URL}>{AUTHOR}</a> watchtower · MIT License
      </footer>
      <Drawer
        scan={scan}
        layout={layout}
        target={drawer}
        playheadMs={playback.playhead}
        docked={panes}
        onClose={closeDrawer}
        accepted={acceptedHere}
        canDecide={Boolean(scan) && scan?.status !== 'running' && !live.current.has(scan?.id ?? '')}
        onAccept={(findingId, reason) => (scan ? backend.accept(scan.id, findingId, reason) : Promise.resolve())}
        onReopen={(key) => backend.reopen(key)}
      />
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
