import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import type { ScanRecord } from '../core/types.ts';
import { defaultSpeed } from './timeline.ts';

export function useMedia(query: string): boolean {
  return useSyncExternalStore(
    (notify) => {
      const mq = matchMedia(query);
      mq.addEventListener('change', notify);
      return () => mq.removeEventListener('change', notify);
    },
    () => matchMedia(query).matches,
    () => false
  );
}

export function useReducedMotion(): boolean {
  return useMedia('(prefers-reduced-motion: reduce)');
}

/** Wall-clock minutes for the top bar; ticks on the minute, not every frame. */
export function useClock(): Date {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    let timer = 0;
    const arm = () => {
      timer = window.setTimeout(
        () => {
          setNow(new Date());
          arm();
        },
        60_000 - (Date.now() % 60_000) + 20
      );
    };
    arm();
    return () => clearTimeout(timer);
  }, []);
  return now;
}

export interface Playback {
  /** Milliseconds of the real scan shown so far. */
  playhead: number;
  playing: boolean;
  /** True while a running scan is followed in real time. */
  following: boolean;
  speed: number;
  setSpeed: (speed: number) => void;
  toggle: () => void;
  restart: () => void;
  seek: (ms: number) => void;
  follow: () => void;
}

/**
 * The replay clock. A finished scan replays at a slowed speed, starting on its own unless the
 * visitor prefers reduced motion; a running scan is followed in real time, as the events arrive.
 */
export function usePlayback(scan: ScanRecord | null, reducedMotion: boolean): Playback {
  const [playhead, setPlayhead] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [following, setFollowing] = useState(false);
  const [speed, setSpeed] = useState(1);

  const scanRef = useRef(scan);
  scanRef.current = scan;
  const speedRef = useRef(speed);
  speedRef.current = speed;
  const headRef = useRef(playhead);
  headRef.current = playhead;
  const playingRef = useRef(playing);
  playingRef.current = playing;
  const followingRef = useRef(following);
  followingRef.current = following;
  /** performance.now() at the scan's millisecond zero, for following a live scan. */
  const anchor = useRef(0);

  const id = scan?.id ?? null;
  const running = scan?.status === 'running';

  // A different scan: start over.
  useEffect(() => {
    const s = scanRef.current;
    if (!s) return;
    // A running scan is shown in real time; a pause and Play carry on at that speed, behind the live edge.
    setSpeed(s.status === 'running' ? 1 : defaultSpeed(Math.max(1, s.durationMs)));
    if (s.status === 'running') {
      anchor.current = performance.now() - s.durationMs;
      setPlayhead(s.durationMs);
      setPlaying(false);
      setFollowing(true);
      return;
    }
    setFollowing(false);
    if (reducedMotion) {
      setPlayhead(s.durationMs);
      setPlaying(false);
    } else {
      setPlayhead(0);
      setPlaying(true);
    }
    // reducedMotion is read once per scan on purpose: changing it mid-replay must not restart it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  // A followed scan that finishes ends on its last frame.
  useEffect(() => {
    const s = scanRef.current;
    if (!s || running) return;
    if (followingRef.current) {
      setPlayhead(s.durationMs);
      setSpeed(defaultSpeed(Math.max(1, s.durationMs)));
    }
    setFollowing(false);
  }, [running]);

  useEffect(() => {
    if (!playing && !following) return;
    let raf = 0;
    let last = performance.now();
    const tick = (now: number) => {
      const s = scanRef.current;
      if (!s) return;
      if (following) {
        setPlayhead(Math.max(s.durationMs, now - anchor.current));
      } else {
        const next = headRef.current + (now - last) * speedRef.current;
        if (next >= s.durationMs) {
          setPlayhead(s.durationMs);
          setPlaying(false);
          // A replay that catches up with a scan still running carries on with it, live.
          if (s.status === 'running') {
            anchor.current = Math.min(anchor.current, now - s.durationMs);
            setFollowing(true);
          }
          return;
        }
        setPlayhead(next);
      }
      last = now;
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [playing, following]);

  const follow = useCallback(() => {
    const s = scanRef.current;
    if (!s || s.status !== 'running') return;
    anchor.current = Math.min(anchor.current, performance.now() - s.durationMs);
    setPlaying(false);
    setFollowing(true);
  }, []);
  /**
   * Pause and Play. Pausing a followed scan freezes the view where it is while the scan runs on;
   * Play then carries on from there. At the end, Play rejoins a running scan and replays a finished one.
   */
  const toggle = useCallback(() => {
    const s = scanRef.current;
    if (!s) return;
    if (followingRef.current || playingRef.current) {
      // Following runs on the wall clock, ahead of the scan's last event; pause on what is shown.
      if (followingRef.current) setPlayhead(Math.min(headRef.current, s.durationMs));
      setFollowing(false);
      setPlaying(false);
      return;
    }
    if (headRef.current >= s.durationMs) {
      if (s.status === 'running') {
        follow();
        return;
      }
      setPlayhead(0);
    }
    setPlaying(true);
  }, [follow]);
  const restart = useCallback(() => {
    setFollowing(false);
    setPlayhead(0);
    setPlaying(true);
  }, []);
  const seek = useCallback((ms: number) => {
    setFollowing(false);
    setPlaying(false);
    setPlayhead(ms);
  }, []);

  return { playhead, playing, following, speed, setSpeed, toggle, restart, seek, follow };
}
