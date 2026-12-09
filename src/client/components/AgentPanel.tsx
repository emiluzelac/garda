import { CheckCircleBoldDuotone, ChevronUpDownBoldDuotone, CopyBoldDuotone, DownloadMinimalisticBoldDuotone, TrashBinMinimalisticBoldDuotone } from '@emiluzelac/icona';
import { type FormEvent, useCallback, useEffect, useId, useState } from 'react';
import type { AgentTokenSummary } from '../../core/types.ts';
import { type AgentPlatform, agents, type Backend } from '../backend.ts';
import { StateIcon } from '../icons.tsx';

const PLATFORM_WORD: Record<AgentPlatform, string> = {
  any: 'Any system',
  linux: 'Linux',
  macos: 'macOS',
  windows: 'Windows',
};

function since(iso: string): string {
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 90) return 'just now';
  if (s < 90 * 60) return `${Math.round(s / 60)} min ago`;
  if (s < 36 * 3600) return `${Math.round(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
  });
}

function commands(token: string, platform: AgentPlatform): string {
  const url = new URL(agents.downloadUrl, location.href).href;
  const lines =
    platform === 'windows'
      ? [
          `$env:GARDA_AGENT_TOKEN = "${token}"`,
          'Invoke-WebRequest -OutFile garda-agent.mjs `',
          '  -Headers @{ Authorization = "Bearer $env:GARDA_AGENT_TOKEN" } `',
          `  ${url}`,
          'node garda-agent.mjs --dir $HOME\\projects',
        ]
      : [
          `export GARDA_AGENT_TOKEN=${token}`,
          'curl -fsSL -o garda-agent.mjs \\',
          '  -H "Authorization: Bearer $GARDA_AGENT_TOKEN" \\',
          `  ${url}`,
          'node garda-agent.mjs --dir ~/projects',
        ];
  return lines.join('\n');
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    await navigator.clipboard.writeText(text);
    setDone(true);
    setTimeout(() => setDone(false), 1600);
  };
  return (
    <button type="button" className="g-btn" data-size="sm" onClick={() => void copy()}>
      {done ? <CheckCircleBoldDuotone size={16} aria-hidden="true" /> : <CopyBoldDuotone size={16} aria-hidden="true" />}
      {done ? 'Copied' : label}
    </button>
  );
}

/**
 * Tokens for the machine agent: make one, run three lines on the machine, watch the scan arrive.
 * The token is shown once; Garda keeps only its hash.
 */
export function AgentPanel({ backend }: { backend: Backend }) {
  const [tokens, setTokens] = useState<AgentTokenSummary[] | null>(null);
  const [created, setCreated] = useState<{
    token: string;
    summary: AgentTokenSummary;
  } | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const nameId = useId();
  const platformId = useId();

  const load = useCallback(() => {
    agents.list().then(setTokens, (err: unknown) => setError(err instanceof Error ? err.message : String(err)));
  }, []);

  useEffect(() => {
    load();
    return backend.subscribe((msg) => {
      if (msg.type === 'agents-changed') load();
    });
  }, [backend, load]);

  const create = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      setCreated(await agents.create(String(f.get('label') ?? '').trim(), String(f.get('platform') ?? 'any') as AgentPlatform));
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (id: string) => {
    setError(null);
    try {
      await agents.revoke(id);
      if (created?.summary.id === id) setCreated(null);
      setConfirming(null);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="g-agent">
      {created ? (
        <section className="g-token" aria-label="Your new token">
          <p className="g-copy">
            Run these on <strong>{created.summary.label}</strong>. The token is shown only now: Garda keeps a hash of it. The agent needs Node.js 20.10 or later and sends nothing
            but the scan.
          </p>
          <pre className="g-cmd">{commands(created.token, created.summary.platform)}</pre>
          <div className="g-token-actions">
            <CopyButton text={commands(created.token, created.summary.platform)} label="Copy the commands" />
            <CopyButton text={created.token} label="Copy the token" />
            <button type="button" className="g-btn" data-size="sm" data-quiet="" onClick={() => setCreated(null)}>
              Make another
            </button>
          </div>
        </section>
      ) : (
        <>
          <p className="g-copy">Make a token for each machine you want to check. Garda then shows the commands to run there, and the scan appears here as it runs.</p>
          <form className="g-agent-new" onSubmit={create}>
            <div className="g-field">
              <label htmlFor={nameId} className="g-sr">
                Machine name
              </label>
              <input id={nameId} name="label" className="g-input" placeholder="Machine name, e.g. build server" maxLength={60} required autoFocus />
            </div>
            <div className="g-field">
              <label htmlFor={platformId} className="g-sr">
                System
              </label>
              <span className="g-select-wrap">
                <select id={platformId} name="platform" className="g-select" defaultValue="any">
                  {(Object.keys(PLATFORM_WORD) as AgentPlatform[]).map((p) => (
                    <option key={p} value={p}>
                      {PLATFORM_WORD[p]}
                    </option>
                  ))}
                </select>
                <span className="g-chev" aria-hidden="true">
                  <ChevronUpDownBoldDuotone size={16} />
                </span>
              </span>
            </div>
            <button type="submit" className="g-btn" data-primary="" disabled={busy}>
              {busy ? 'Making…' : 'Make a token'}
            </button>
          </form>
        </>
      )}

      <section className="g-tokens" aria-labelledby={`${nameId}-list`}>
        <h2 id={`${nameId}-list`} className="g-eyebrow">
          Machines
        </h2>
        {tokens === null ? (
          <p className="g-note">Loading…</p>
        ) : tokens.length === 0 ? (
          <p className="g-note">No machine has a token yet.</p>
        ) : (
          <ul className="g-list">
            {tokens.map((t) => (
              <li key={t.id} className="g-token-row">
                <span className="g-token-n">{t.label}</span>
                <span className="g-token-m">
                  <span>{PLATFORM_WORD[t.platform]}</span>
                  <span className="g-num">{t.prefix}…</span>
                  <span>{t.lastSeenIso ? `seen ${since(t.lastSeenIso)}${t.lastHostname ? ` on ${t.lastHostname}` : ''}` : 'not used yet'}</span>
                </span>
                {confirming === t.id ? (
                  <span className="g-token-confirm">
                    <button type="button" className="g-btn" data-size="sm" data-danger="" onClick={() => void revoke(t.id)}>
                      Revoke
                    </button>
                    <button type="button" className="g-btn" data-size="sm" data-quiet="" onClick={() => setConfirming(null)}>
                      Keep
                    </button>
                  </span>
                ) : (
                  <button type="button" className="g-icon-b" data-danger="" aria-label={`Revoke the token for ${t.label}`} title="Revoke" onClick={() => setConfirming(t.id)}>
                    <TrashBinMinimalisticBoldDuotone size={20} aria-hidden="true" />
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        <a className="g-btn" data-size="sm" data-quiet="" href={agents.downloadUrl} download="garda-agent.mjs">
          <DownloadMinimalisticBoldDuotone size={16} aria-hidden="true" />
          Download the agent file
        </a>
      </section>

      {error && (
        <p className="g-error" role="alert">
          <StateIcon state="problem" size={16} />
          <span>{error}</span>
        </p>
      )}
    </div>
  );
}
