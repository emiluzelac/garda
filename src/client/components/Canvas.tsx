import { MagnifierZoomInLinear, MagnifierZoomOutLinear, MaximizeLinear } from '@emiluzelac/icona';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { ScanRecord, StepKind } from '../../core/types.ts';
import { ACCENT, INK, INK_2, KIND_COLOR, LINE_2, NODATA, OK_INK, PROBLEM_INK, rgba, SEVERITY_COLOR } from '../palette.ts';
import { findingsAt, formatMs, KIND_LABEL, type Layout, type LayoutNode, type Snapshot, worstSeverity } from '../timeline.ts';

interface CanvasProps {
  scan: ScanRecord;
  layout: Layout;
  snapshot: Snapshot;
  /** Scan milliseconds that pass per millisecond on screen (1 = real time). */
  speed: number;
  reducedMotion: boolean;
  selectedStepId: string | null;
  onSelectStep: (stepId: string) => void;
  /** The finding the rail is pointing at: its step glows and its position is reported each frame. */
  focusStepId?: string | null;
  /** A step lit from outside the picture (a finding card under the pointer): its path from the scope lights up. */
  hoverStepId?: string | null;
  /** Where the focused step is on the page now, in client pixels; null when it is out of sight. */
  onFocusPoint?: (point: { x: number; y: number } | null) => void;
}

interface Transform {
  scale: number;
  x: number;
  y: number;
}

const IDENTITY: Transform = { scale: 1, x: 0, y: 0 };
/** How long the drawing effects last on screen, whatever the replay speed. */
const EDGE_DRAW_MS = 420;
const BIRTH_MS = 650;
const RIPPLE_MS = 1600;

function bezier(p0: number, p1: number, p2: number, p3: number, t: number): number {
  const m = 1 - t;
  return m * m * m * p0 + 3 * m * m * t * p1 + 3 * m * t * t * p2 + t * t * t * p3;
}

/** A soft round glow, drawn once per color and size and then stamped; gradients per node per frame are too slow for big scans. */
const SPRITES = new Map<string, HTMLCanvasElement>();
function glowSprite(color: string, radius: number, dpr: number): HTMLCanvasElement {
  const key = `${color}:${radius}:${dpr}`;
  let sprite = SPRITES.get(key);
  if (!sprite) {
    sprite = document.createElement('canvas');
    const px = Math.ceil(radius * 2 * dpr);
    sprite.width = px;
    sprite.height = px;
    const g = sprite.getContext('2d');
    if (g) {
      const grad = g.createRadialGradient(px / 2, px / 2, 0, px / 2, px / 2, px / 2);
      grad.addColorStop(0, rgba(color, 0.9));
      grad.addColorStop(0.18, rgba(color, 0.42));
      grad.addColorStop(0.5, rgba(color, 0.1));
      grad.addColorStop(1, rgba(color, 0));
      g.fillStyle = grad;
      g.fillRect(0, 0, px, px);
    }
    SPRITES.set(key, sprite);
  }
  return sprite;
}

function seed(id: string): number {
  let h = 0;
  for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) | 0;
  return ((h >>> 0) % 1000) / 1000;
}

export function Canvas({ scan, layout, snapshot, speed, reducedMotion, selectedStepId, onSelectStep, focusStepId = null, hoverStepId = null, onFocusPoint }: CanvasProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [size, setSize] = useState({ width: 900, height: 560 });
  const [transform, setTransform] = useState<Transform>(IDENTITY);
  const [hover, setHover] = useState<{ id: string; x: number; y: number } | null>(null);
  const [kindFilter, setKindFilter] = useState<StepKind | null>(null);

  // The animation loop reads the latest props from here instead of restarting on every change.
  const live = useRef({ scan, layout, snapshot, speed, reducedMotion, selectedStepId, transform, size, hoverId: null as string | null, kindFilter, focusStepId, onFocusPoint });
  live.current = { scan, layout, snapshot, speed, reducedMotion, selectedStepId, transform, size, hoverId: hover?.id ?? null, kindFilter, focusStepId, onFocusPoint };

  /** Where each node is drawn now; it glides toward its layout position as a live scan grows. */
  const shown = useRef(new Map<string, { x: number; y: number }>());
  /**
   * When each effect started, in performance.now() time. Effects (an edge drawing itself, a birth
   * flash, a finding's ripple) run in screen time, so they finish even after the replay pauses
   * or reaches its end; something already long past when first seen starts as already finished.
   */
  const effectStart = useRef(new Map<string, [start: number, atMs: number]>());
  const lastPlayhead = useRef(0);
  const drag = useRef({ active: false, moved: false, sx: 0, sy: 0, ox: 0, oy: 0 });

  useEffect(() => {
    shown.current = new Map();
    effectStart.current = new Map();
    setTransform(IDENTITY);
    setKindFilter(null);
  }, [scan.id]);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width > 0 && height > 0) setSize({ width, height });
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const narrow = size.width < 640;
  const plot = useMemo(() => {
    const left = narrow ? 92 : 132;
    return { left, top: 14, w: Math.max(160, size.width - left - 20), h: Math.max(200, size.height - 14 - (narrow ? 20 : 52)) };
  }, [size, narrow]);
  const plotRef = useRef(plot);
  plotRef.current = plot;

  const toScreen = (nx: number, ny: number, t: Transform) => {
    const p = plotRef.current;
    const cx = p.left + p.w / 2;
    const cy = p.top + p.h / 2;
    return { x: cx + (p.left + nx * p.w - cx) * t.scale + t.x, y: cy + (p.top + ny * p.h - cy) * t.scale + t.y };
  };

  // Lineage of the hovered or selected step: its ancestors and its direct children.
  const lineage = useMemo(() => {
    const id = hover?.id ?? hoverStepId ?? selectedStepId;
    if (!id || !layout.byId.has(id)) return null;
    const set = new Set<string>([id]);
    let cur = layout.byId.get(id)?.step.parentId ?? null;
    while (cur) {
      set.add(cur);
      cur = layout.byId.get(cur)?.step.parentId ?? null;
    }
    for (const c of layout.children.get(id) ?? []) set.add(c);
    return set;
  }, [hover?.id, hoverStepId, selectedStepId, layout]);
  const lineageRef = useRef(lineage);
  lineageRef.current = lineage;

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !ctx) return;
    let raf = 0;
    let last = performance.now();

    const frame = (now: number) => {
      const dt = Math.min(64, now - last);
      last = now;
      const {
        layout: lay,
        snapshot: snap,
        speed: sp,
        reducedMotion: still,
        selectedStepId: sel,
        transform: t,
        size: sz,
        hoverId,
        kindFilter: kf,
        focusStepId: focusId,
        onFocusPoint: report,
      } = live.current;
      const dpr = window.devicePixelRatio || 1;
      if (canvas.width !== Math.round(sz.width * dpr) || canvas.height !== Math.round(sz.height * dpr)) {
        canvas.width = Math.round(sz.width * dpr);
        canvas.height = Math.round(sz.height * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, sz.width, sz.height);

      const ph = snap.playheadMs;
      const starts = effectStart.current;
      // Scrubbing back forgets effects that are now in the future, so they play again.
      if (ph < lastPlayhead.current) for (const [key, [, atMs]] of starts) if (atMs > ph) starts.delete(key);
      lastPlayhead.current = ph;
      const age = (key: string, atMs: number) => {
        if (still) return Number.POSITIVE_INFINITY;
        if (atMs > ph) return -1;
        let entry = starts.get(key);
        if (!entry || entry[1] !== atMs) {
          entry = [now - (ph - atMs) / Math.max(sp, 1e-6), atMs];
          starts.set(key, entry);
        }
        return now - entry[0];
      };
      const lin = lineageRef.current;
      const dimAll = Boolean(lin || kf);

      // Positions glide toward the layout (a live scan re-lays itself out as steps arrive).
      const ease = still ? 1 : 1 - Math.exp(-dt / 140);
      const pos = new Map<string, { x: number; y: number }>();
      for (const n of lay.nodes) {
        let cur = shown.current.get(n.step.id);
        if (!cur) {
          const parent = n.step.parentId ? shown.current.get(n.step.parentId) : undefined;
          cur = parent ? { ...parent } : { x: n.x, y: n.y };
          shown.current.set(n.step.id, cur);
        }
        cur.x += (n.x - cur.x) * ease;
        cur.y += (n.y - cur.y) * ease;
        pos.set(n.step.id, toScreen(cur.x, cur.y, t));
      }

      // 1. Lane rules
      ctx.setLineDash([2, 7]);
      ctx.lineWidth = 1;
      ctx.strokeStyle = rgba(LINE_2, 0.45);
      for (let i = 1; i < lay.lanes; i++) {
        const y = toScreen(0, i / lay.lanes, t).y;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(sz.width, y);
        ctx.stroke();
      }
      ctx.setLineDash([]);

      // Nodes shrink a little as a scan grows, so hundreds of them still read as a picture.
      const k = lay.nodes.length > 400 ? 0.72 : lay.nodes.length > 150 ? 0.86 : 1;
      const visible = (n: LayoutNode) => n.step.startMs <= ph;
      const findingVisible = (n: LayoutNode) => n.findings.some((f) => f.atMs <= ph);
      const highlighted = (n: LayoutNode) => (lin ? lin.has(n.step.id) : true) && (kf ? n.step.kind === kf : true);

      // 2. Edges. Settled, unremarkable edges go into one path; the rest are drawn one by one.
      type Curve = [number, number, number, number, number, number, number, number];
      const settled: Curve[] = [];
      const faded: Curve[] = [];
      for (const n of lay.nodes) {
        if (!n.step.parentId || !visible(n)) continue;
        const a = pos.get(n.step.parentId);
        const b = pos.get(n.step.id);
        const parent = lay.byId.get(n.step.parentId);
        if (!a || !b || !parent) continue;
        const dy = b.y - a.y;
        const c1x = a.x;
        const c1y = a.y + dy * 0.52;
        const c2x = b.x;
        const c2y = b.y - dy * 0.52;
        const progress = Math.min(1, Math.max(0, age(`e:${n.step.id}`, n.step.startMs) / EDGE_DRAW_MS));
        const isLit = dimAll && highlighted(n) && (lin ? lin.has(parent.step.id) : true);
        const dim = dimAll && !isLit;
        const hasFinding = findingVisible(n);
        const running = n.step.endMs === null || n.step.endMs > ph;
        if (progress >= 1 && !isLit && !hasFinding && !running) {
          (dim ? faded : settled).push([a.x, a.y, c1x, c1y, c2x, c2y, b.x, b.y]);
          continue;
        }
        const sev = hasFinding ? worstSeverity(n.findings.filter((f) => f.atMs <= ph)) : null;
        const base = sev ? SEVERITY_COLOR[sev] : isLit ? ACCENT : INK_2;
        const alpha = dim ? 0.05 : isLit ? 0.95 : sev ? 0.7 : progress < 1 ? 0.75 : running ? 0.55 : 0.45;
        ctx.save();
        ctx.strokeStyle = rgba(base, alpha);
        ctx.lineWidth = isLit ? 2 : sev ? 1.5 : progress < 1 ? 1.6 : 1.2;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        let tipX = b.x;
        let tipY = b.y;
        if (progress >= 0.995) ctx.bezierCurveTo(c1x, c1y, c2x, c2y, b.x, b.y);
        else {
          for (let k = 1; k <= 18; k++) {
            const tt = (k / 18) * progress;
            tipX = bezier(a.x, c1x, c2x, b.x, tt);
            tipY = bezier(a.y, c1y, c2y, b.y, tt);
            ctx.lineTo(tipX, tipY);
          }
        }
        ctx.stroke();
        if (progress < 0.995 && !dim) {
          const g = ctx.createRadialGradient(tipX, tipY, 0, tipX, tipY, 8);
          g.addColorStop(0, 'rgba(255,255,255,0.95)');
          g.addColorStop(0.45, rgba(ACCENT, 0.55));
          g.addColorStop(1, rgba(ACCENT, 0));
          ctx.fillStyle = g;
          ctx.beginPath();
          ctx.arc(tipX, tipY, 8, 0, Math.PI * 2);
          ctx.fill();
        }
        // A request still in flight: light travels down its edge until the answer comes back.
        if (progress >= 1 && running && !dim && !still) {
          for (const offset of [0, 0.5]) {
            const phase = (now * 0.0009 + seed(n.step.id) + offset) % 1;
            ctx.fillStyle = rgba(INK, 0.9);
            ctx.beginPath();
            ctx.arc(bezier(a.x, c1x, c2x, b.x, phase), bezier(a.y, c1y, c2y, b.y, phase), 1.7, 0, Math.PI * 2);
            ctx.fill();
          }
        }
        ctx.restore();
      }
      const strokeAll = (curves: Curve[], style: string) => {
        if (!curves.length) return;
        ctx.beginPath();
        for (const [ax, ay, c1x, c1y, c2x, c2y, bx, by] of curves) {
          ctx.moveTo(ax, ay);
          ctx.bezierCurveTo(c1x, c1y, c2x, c2y, bx, by);
        }
        ctx.strokeStyle = style;
        ctx.lineWidth = curves.length > 400 ? 0.8 : 1.1;
        ctx.stroke();
      };
      strokeAll(faded, rgba(INK_2, 0.04));
      strokeAll(settled, rgba(ACCENT, settled.length > 400 ? 0.16 : settled.length > 120 ? 0.24 : 0.34));

      // 3. Nodes
      for (const n of lay.nodes) {
        if (!visible(n)) continue;
        const p = pos.get(n.step.id);
        if (!p) continue;
        const st = n.step;
        const running = st.endMs === null || st.endMs > ph;
        const isSel = st.id === sel || st.id === hoverId;
        const focused = st.id === focusId;
        // The finding the line leaves from is never dimmed, whatever else is lit.
        const dim = dimAll && !highlighted(n) && !isSel && !focused;
        ctx.globalAlpha = dim ? 0.12 : 1;
        const born = age(`b:${st.id}`, st.startMs);
        if (born < BIRTH_MS && !dim) {
          const b = born / BIRTH_MS;
          ctx.fillStyle = rgba(ACCENT, (1 - b) * 0.4);
          ctx.beginPath();
          ctx.arc(p.x, p.y, 3 + (1 - b) * 14, 0, Math.PI * 2);
          ctx.fill();
        }
        const shownFindings = n.findings.filter((f) => f.atMs <= ph);
        const sev = worstSeverity(shownFindings);

        if (sev) {
          const color = SEVERITY_COLOR[sev];
          const since = age(`f:${st.id}`, Math.min(...shownFindings.map((f) => f.atMs)));
          if (since < RIPPLE_MS && !dim) {
            const w = since / RIPPLE_MS;
            ctx.strokeStyle = rgba(color, (1 - w) * 0.8);
            ctx.lineWidth = 1.5;
            ctx.beginPath();
            ctx.arc(p.x, p.y, 6 + w * 22, 0, Math.PI * 2);
            ctx.stroke();
          }
          const glowR = (isSel || focused ? 30 : 22) * k;
          ctx.drawImage(glowSprite(color, glowR, dpr), p.x - glowR, p.y - glowR, glowR * 2, glowR * 2);
          // A ring stays around every finding, so they read at a glance among hundreds of checks.
          if (!dim) {
            const pulse = focused && !still ? 0.5 + 0.5 * Math.sin(now * 0.004) : 0.5;
            ctx.strokeStyle = rgba(color, focused ? 0.35 + pulse * 0.3 : 0.28);
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.arc(p.x, p.y, (focused ? 17 + pulse * 3 : 12) * k, 0, Math.PI * 2);
            ctx.stroke();
          }
          const r = (isSel || focused ? 8 : 6.4) * k;
          ctx.fillStyle = color;
          // The newest finding is outlined in white, so the eye finds it among the rest.
          ctx.strokeStyle = focused ? '#ffffff' : '#07060c';
          ctx.lineWidth = focused ? 1.8 : 1.4;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y - r);
          ctx.lineTo(p.x + r, p.y);
          ctx.lineTo(p.x, p.y + r);
          ctx.lineTo(p.x - r, p.y);
          ctx.closePath();
          ctx.fill();
          ctx.stroke();
        } else if (st.kind === 'scope') {
          const pulse = still ? 0.5 : 0.5 + 0.5 * Math.sin(now * 0.004);
          const halo = running ? 26 + pulse * 6 : 22;
          ctx.drawImage(glowSprite('#ffffff', halo, dpr), p.x - halo, p.y - halo, halo * 2, halo * 2);
          ctx.fillStyle = '#ffffff';
          ctx.beginPath();
          ctx.arc(p.x, p.y, 6, 0, Math.PI * 2);
          ctx.fill();
        } else if (st.kind === 'check') {
          const r = (isSel ? 4.4 : 3.2) * k;
          const status = n.check?.status ?? (st.status === 'ok' ? 'passed' : st.status === 'skipped' ? 'not-checked' : 'failed');
          if (status === 'passed') {
            if (!dim) ctx.drawImage(glowSprite(OK_INK, 9 * k, dpr), p.x - 9 * k, p.y - 9 * k, 18 * k, 18 * k);
            ctx.fillStyle = rgba(OK_INK, 0.95);
            ctx.fillRect(p.x - r, p.y - r, r * 2, r * 2);
          } else if (status === 'not-checked') {
            ctx.strokeStyle = NODATA;
            ctx.lineWidth = 1;
            ctx.strokeRect(p.x - r, p.y - r, r * 2, r * 2);
          } else {
            ctx.strokeStyle = PROBLEM_INK;
            ctx.lineWidth = 1.2;
            ctx.strokeRect(p.x - r, p.y - r, r * 2, r * 2);
          }
        } else {
          const r = (isSel ? 5.6 : 4.2) * k;
          const color = KIND_COLOR[st.kind];
          if (!dim) {
            const gr = (running ? 16 : 12) * k;
            ctx.drawImage(glowSprite(running ? '#ffffff' : color, gr, dpr), p.x - gr, p.y - gr, gr * 2, gr * 2);
          }
          ctx.fillStyle = running ? '#ffffff' : st.status === 'skipped' ? NODATA : color;
          ctx.beginPath();
          ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
          ctx.fill();
          if (st.status === 'error' && !running) {
            ctx.strokeStyle = PROBLEM_INK;
            ctx.lineWidth = 1.4;
            ctx.beginPath();
            ctx.arc(p.x, p.y, r + 2.4, 0, Math.PI * 2);
            ctx.stroke();
          }
        }
        if (isSel) {
          ctx.strokeStyle = ACCENT;
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.arc(p.x, p.y, 9, 0, Math.PI * 2);
          ctx.stroke();
        }
        ctx.globalAlpha = 1;
      }

      if (report) {
        const fp = focusId ? pos.get(focusId) : undefined;
        const node = focusId ? lay.byId.get(focusId) : undefined;
        const shownNow = fp && node && node.findings.some((f) => f.atMs <= ph) && fp.x >= 0 && fp.x <= sz.width && fp.y >= 0 && fp.y <= sz.height;
        if (shownNow) {
          const rect = canvas.getBoundingClientRect();
          report({ x: rect.left + fp.x, y: rect.top + fp.y });
        } else report(null);
      }
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
  }, []);

  // Wheel zoom needs a non-passive listener to keep the page from scrolling.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onWheel = (e: WheelEvent) => {
      if (e.ctrlKey || Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
        e.preventDefault();
        const factor = Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0015));
        setTransform((p) => ({ ...p, scale: Math.min(6, Math.max(0.5, p.scale * factor)) }));
      }
    };
    canvas.addEventListener('wheel', onWheel, { passive: false });
    return () => canvas.removeEventListener('wheel', onWheel);
  }, []);

  const nodeAt = (clientX: number, clientY: number): LayoutNode | null => {
    const rect = canvasRef.current?.getBoundingClientRect();
    if (!rect) return null;
    const x = clientX - rect.left;
    const y = clientY - rect.top;
    let best: LayoutNode | null = null;
    let bestD = 16 * 16;
    for (const n of layout.nodes) {
      if (n.step.startMs > snapshot.playheadMs) continue;
      const cur = shown.current.get(n.step.id) ?? n;
      const p = toScreen(cur.x, cur.y, transform);
      const d = (p.x - x) ** 2 + (p.y - y) ** 2;
      if (d < bestD) {
        bestD = d;
        best = n;
      }
    }
    return best;
  };

  const hovered = hover ? layout.byId.get(hover.id) : null;
  const hoveredFindings = hovered ? findingsAt(hovered.findings, snapshot.playheadMs).length : 0;
  const kinds = useMemo(() => {
    const counts = new Map<StepKind, number>();
    for (const s of scan.steps) counts.set(s.kind, (counts.get(s.kind) ?? 0) + 1);
    return (['scope', 'dns', 'http', 'tls', 'api', 'host', 'parse', 'check'] as StepKind[]).filter((k) => counts.has(k)).map((k) => ({ kind: k, count: counts.get(k) ?? 0 }));
  }, [scan.steps]);

  const passed = snapshot.checks.passed;
  const label = `${scan.title}: ${scan.steps.length} steps in ${scan.stages.length} lanes, ${passed} checks passed, ${snapshot.findings.length} findings so far. The lists beside this picture hold the same information.`;

  return (
    <div className="g-canvas">
      <div ref={wrapRef} className="g-canvas-stage">
        <div className="g-lanes" aria-hidden="true">
          {scan.stages.map((stage, i) => {
            const c = snapshot.lanes[i] ?? { total: 0, done: 0, running: 0 };
            const y = toScreen(0, (i + 0.5) / layout.lanes, transform).y;
            return (
              <div key={stage.code + stage.label} className="g-lane" style={{ translate: `0 ${y}px` }}>
                <span className="g-lane-h">
                  <span className="g-lane-code">{stage.code}</span>
                  <span className="g-lane-name">{stage.label}</span>
                </span>
                <span className="g-lane-n">
                  {c.done + c.running}
                  <span className="g-dim"> / {c.total}</span>
                </span>
              </div>
            );
          })}
        </div>
        <canvas
          ref={canvasRef}
          role="img"
          aria-label={label}
          data-testid="trace-canvas"
          className={hovered ? 'g-pointer' : 'g-grab'}
          onPointerDown={(e) => {
            drag.current = { active: true, moved: false, sx: e.clientX, sy: e.clientY, ox: transform.x, oy: transform.y };
            e.currentTarget.setPointerCapture(e.pointerId);
          }}
          onPointerMove={(e) => {
            const d = drag.current;
            if (d.active) {
              const dx = e.clientX - d.sx;
              const dy = e.clientY - d.sy;
              if (Math.abs(dx) + Math.abs(dy) > 4) d.moved = true;
              if (d.moved) {
                setTransform((p) => ({ ...p, x: d.ox + dx, y: d.oy + dy }));
                return;
              }
            }
            const hit = nodeAt(e.clientX, e.clientY);
            const rect = e.currentTarget.getBoundingClientRect();
            setHover(hit ? { id: hit.step.id, x: e.clientX - rect.left, y: e.clientY - rect.top } : null);
          }}
          onPointerUp={(e) => {
            const moved = drag.current.moved;
            drag.current.active = false;
            if (!moved) {
              const hit = nodeAt(e.clientX, e.clientY);
              if (hit) onSelectStep(hit.step.id);
            }
          }}
          onPointerLeave={() => {
            drag.current.active = false;
            setHover(null);
          }}
        />
        {hovered && hover && (
          <div className="g-tip" style={{ left: Math.min(size.width - 260, hover.x + 16), top: Math.max(8, hover.y - 20) }}>
            <div className="g-tip-h">
              <span className="g-tip-kind" style={{ color: KIND_COLOR[hovered.step.kind] }}>
                {KIND_LABEL[hovered.step.kind]}
              </span>
              <span className="g-num g-dim">T+{formatMs(hovered.step.startMs)}</span>
            </div>
            <p className="g-tip-l">{hovered.step.label}</p>
            <p className="g-tip-m">
              {hovered.step.kind === 'check'
                ? (hovered.check?.status ?? 'check').replace('-', ' ')
                : hovered.step.endMs === null || hovered.step.endMs > snapshot.playheadMs
                  ? 'running'
                  : `took ${formatMs(hovered.step.endMs - hovered.step.startMs)}`}
              {hoveredFindings > 0 && ` · ${hoveredFindings} finding${hoveredFindings > 1 ? 's' : ''}`}
            </p>
          </div>
        )}
      </div>

      <div className="g-canvas-foot">
        <div className="g-legend" role="group" aria-label="Show one kind of step">
          {kinds.map(({ kind, count }) => (
            <button key={kind} type="button" className="g-legend-b" aria-pressed={kindFilter === kind} onClick={() => setKindFilter((k) => (k === kind ? null : kind))}>
              <span className={`g-legend-dot${kind === 'check' ? ' g-sq' : ''}`} style={{ background: KIND_COLOR[kind] }} aria-hidden="true" />
              {KIND_LABEL[kind]}
              <span className="g-num g-dim">{count}</span>
            </button>
          ))}
          <span className="g-legend-key" aria-hidden="true">
            <span className="g-legend-dia" style={{ background: SEVERITY_COLOR[worstSeverity(scan.findings) ?? 'high'] }} />
            finding
          </span>
        </div>
        <div className="g-zoom" role="group" aria-label="Zoom">
          <button type="button" aria-label="Zoom out" title="Zoom out" onClick={() => setTransform((p) => ({ ...p, scale: Math.max(0.5, p.scale / 1.25) }))}>
            <MagnifierZoomOutLinear size={18} aria-hidden="true" />
          </button>
          <button type="button" aria-label="Fit to view" title="Fit to view" onClick={() => setTransform(IDENTITY)}>
            <MaximizeLinear size={18} aria-hidden="true" />
          </button>
          <button type="button" aria-label="Zoom in" title="Zoom in" onClick={() => setTransform((p) => ({ ...p, scale: Math.min(6, p.scale * 1.25) }))}>
            <MagnifierZoomInLinear size={18} aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
}
