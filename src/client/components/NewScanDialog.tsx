import {
  BoxBoldDuotone,
  ChevronUpDownBoldDuotone,
  CodeBoldDuotone,
  DocumentTextBoldDuotone,
  GlobalBoldDuotone,
  ImportBoldDuotone,
  LaptopBoldDuotone,
  Radar2BoldDuotone,
  ShieldWarningBoldDuotone,
  UploadMinimalisticBoldDuotone,
} from '@emiluzelac/icona';
import { type ComponentType, type DragEvent, type FormEvent, type InputHTMLAttributes, type ReactNode, useId, useState } from 'react';
import { DEPS_DEV_SYSTEM, ECOSYSTEMS, MAX_UPLOAD_BYTES, SUPPORTED_FILES } from '../../core/catalog.ts';
import type { ScanRequest } from '../../core/requests.ts';
import type { Backend } from '../backend.ts';
import { StateIcon } from '../icons.tsx';
import { AgentPanel } from './AgentPanel.tsx';
import { CloseButton, Modal } from './Modal.tsx';

type Kind = ScanRequest['type'] | 'agent' | 'import';

const KINDS: { id: Kind; name: string; what: string; Icon: ComponentType<{ size?: number; 'aria-hidden'?: boolean }>; server?: true }[] = [
  { id: 'web', name: 'Website', what: 'DNS, TLS, headers, cookies', Icon: GlobalBoldDuotone, server: true },
  { id: 'dependencies', name: 'Lockfile', what: 'Every dependency against OSV', Icon: DocumentTextBoldDuotone },
  { id: 'package', name: 'Package', what: 'One version, every advisory', Icon: BoxBoldDuotone },
  { id: 'github', name: 'Repository', what: 'A GitHub repo and its dependencies', Icon: CodeBoldDuotone },
  { id: 'dns', name: 'Domain', what: 'SPF, DMARC, MTA-STS, CAA, DNSSEC', Icon: Radar2BoldDuotone },
  { id: 'advisories', name: 'Advisories', what: 'Newest advisories against your packages', Icon: ShieldWarningBoldDuotone },
  { id: 'agent', name: 'Machine', what: 'Ports, firewall, SSH, updates', Icon: LaptopBoldDuotone, server: true },
  { id: 'import', name: 'Import', what: 'A scan saved as JSON', Icon: ImportBoldDuotone },
];

const MAX_IMPORT_BYTES = 24 * 1024 * 1024;

interface Picked {
  name: string;
  size: number;
  text: string;
}

function sizeWord(bytes: number): string {
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** A file chooser that also takes a dropped file. The native input stays in the tab order. */
function FileDrop({
  accept,
  max,
  file,
  onFile,
  onError,
  title,
  hint,
}: {
  accept: string;
  max: number;
  file: Picked | null;
  onFile: (f: Picked) => void;
  onError: (m: string) => void;
  title: string;
  hint: ReactNode;
}) {
  const [over, setOver] = useState(false);
  const take = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > max) {
      onError(`${f.name} is ${sizeWord(f.size)}; the limit is ${sizeWord(max)}.`);
      return;
    }
    onFile({ name: f.name, size: f.size, text: await f.text() });
  };
  const onDrop = (e: DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    setOver(false);
    void take(e.dataTransfer.files[0]);
  };
  return (
    <label
      className="g-drop"
      data-over={over || undefined}
      data-picked={file ? '' : undefined}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={onDrop}
    >
      <input type="file" className="g-sr" accept={accept} onChange={(e) => void take(e.currentTarget.files?.[0])} />
      <UploadMinimalisticBoldDuotone size={28} aria-hidden="true" />
      {file ? (
        <span className="g-drop-t">
          <strong>{file.name}</strong>
          <span className="g-num">{sizeWord(file.size)} · choose another to replace it</span>
        </span>
      ) : (
        <span className="g-drop-t">
          <strong>{title}</strong>
          <span>{hint}</span>
        </span>
      )}
    </label>
  );
}

/** A text box whose placeholder names it; the label is kept for screen readers. */
function Field({ name, label, hint, ...input }: { name: string; label: string; hint?: ReactNode } & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <div className="g-field">
      <label htmlFor={id} className="g-sr">
        {label}
      </label>
      <input id={id} name={name} className="g-input" placeholder={label} spellCheck={false} autoCapitalize="off" autoCorrect="off" {...input} />
      {hint && <span className="g-hint">{hint}</span>}
    </div>
  );
}

function Select({
  name,
  label,
  children,
  defaultValue,
  onChange,
}: {
  name: string;
  label: string;
  children: ReactNode;
  defaultValue?: string;
  onChange?: (value: string) => void;
}) {
  const id = useId();
  return (
    <div className="g-field">
      <label htmlFor={id} className="g-sr">
        {label}
      </label>
      <span className="g-select-wrap">
        <select id={id} name={name} className="g-select" defaultValue={defaultValue} onChange={(e) => onChange?.(e.currentTarget.value)}>
          {children}
        </select>
        <span className="g-chev" aria-hidden="true">
          <ChevronUpDownBoldDuotone size={16} />
        </span>
      </span>
    </div>
  );
}

export function NewScanDialog({ open, backend, onClose, onStarted }: { open: boolean; backend: Backend; onClose: () => void; onStarted: (id: string) => void }) {
  return (
    <Modal open={open} onClose={onClose} labelledBy="g-new-h" className="g-new">
      <NewScanBody backend={backend} onClose={onClose} onStarted={onStarted} />
    </Modal>
  );
}

function NewScanBody({ backend, onClose, onStarted }: { backend: Backend; onClose: () => void; onStarted: (id: string) => void }) {
  const server = backend.mode === 'server';
  const [kind, setKind] = useState<Kind>(server ? 'web' : 'dependencies');
  const [file, setFile] = useState<Picked | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ecosystem, setEcosystem] = useState<string>('npm');

  const choose = (k: Kind) => {
    setKind(k);
    setFile(null);
    setError(null);
  };

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const text = (key: string) => String(f.get(key) ?? '').trim();
    setError(null);
    let run: () => Promise<string>;
    switch (kind) {
      case 'web':
        run = () => backend.start({ type: 'web', url: text('url') });
        break;
      case 'dependencies':
        if (!file) return setError('Choose a lockfile or manifest first.');
        run = () => backend.start({ type: 'dependencies', filename: file.name, content: file.text });
        break;
      case 'package':
        run = () => backend.start({ type: 'package', ecosystem: text('ecosystem'), name: text('name'), version: text('version') || undefined });
        break;
      case 'github':
        run = () => backend.start({ type: 'github', repository: text('repository') });
        break;
      case 'dns':
        run = () => backend.start({ type: 'dns', domain: text('domain') });
        break;
      case 'advisories':
        run = () => backend.start({ type: 'advisories', ecosystem: text('ecosystem') || undefined });
        break;
      case 'import': {
        if (!file) return setError('Choose a scan file first.');
        let raw: unknown;
        try {
          raw = JSON.parse(file.text);
        } catch {
          return setError(`${file.name} is not JSON.`);
        }
        run = () => backend.importScan(raw);
        break;
      }
      default:
        return;
    }
    setBusy(true);
    try {
      onStarted(await run());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const needsVersion = !DEPS_DEV_SYSTEM[ecosystem as keyof typeof DEPS_DEV_SYSTEM];

  return (
    <>
      <CloseButton />
      <header className="g-panel-h">
        <h1 id="g-new-h" className="g-ptitle">
          New scan
        </h1>
        <span className="g-role">{server ? 'runs on this server' : 'runs in this browser'}</span>
      </header>
      <div className="g-modal-body">
        <fieldset className="g-kinds">
          <legend className="g-sr">What to scan</legend>
          {KINDS.map(({ id, name, what, Icon, server: needsServer }) => {
            const off = needsServer && !server;
            return (
              <label key={id} className="g-kind" data-off={off || undefined}>
                <input type="radio" name="kind" className="g-sr" value={id} checked={kind === id} disabled={off} onChange={() => choose(id)} />
                <Icon size={24} aria-hidden={true} />
                <span className="g-kind-n">{name}</span>
                <span className="g-kind-w">{off ? 'Needs a Garda server' : what}</span>
              </label>
            );
          })}
        </fieldset>

        {kind === 'agent' ? (
          <AgentPanel backend={backend} />
        ) : (
          <form id="g-new-form" className="g-form" onSubmit={submit} noValidate={false}>
            {kind === 'web' && (
              <Field
                key="web"
                name="url"
                label="https://example.com"
                type="url"
                required
                autoFocus
                inputMode="url"
                hint="Garda resolves the name, opens TLS, reads the headers and cookies, and checks them. Public addresses only."
              />
            )}
            {kind === 'dependencies' && (
              <FileDrop
                accept=".json,.lock,.yaml,.yml,.txt,.toml,.mod"
                max={MAX_UPLOAD_BYTES}
                file={file}
                onFile={setFile}
                onError={setError}
                title="Drop a lockfile or manifest here, or choose one"
                hint={`${SUPPORTED_FILES.slice(0, 6).join(', ')} and ${SUPPORTED_FILES.length - 6} more. Only names and versions leave ${server ? 'the server' : 'this browser'}.`}
              />
            )}
            {kind === 'package' && (
              <div className="g-row3">
                <Select name="ecosystem" label="Ecosystem" defaultValue={ecosystem} onChange={setEcosystem}>
                  {ECOSYSTEMS.map((e) => (
                    <option key={e} value={e}>
                      {e}
                    </option>
                  ))}
                </Select>
                <Field key="pkg" name="name" label="Package name, e.g. lodash" required autoFocus />
                <Field name="version" label={needsVersion ? 'Version' : 'Version (latest if empty)'} required={needsVersion} />
              </div>
            )}
            {kind === 'github' && (
              <Field
                key="gh"
                name="repository"
                label="owner/name or a github.com address"
                required
                autoFocus
                hint="Public repositories. Garda reads the settings, the top-level files and the dependency file at the root."
              />
            )}
            {kind === 'dns' && (
              <Field
                key="dns"
                name="domain"
                label="example.com"
                required
                autoFocus
                hint="Read through Google Public DNS: SPF, DMARC, MTA-STS, CAA and DNSSEC. DKIM keys sit under names only the sender knows, so DNS alone cannot check them."
              />
            )}
            {kind === 'advisories' && (
              <>
                <Select name="ecosystem" label="Ecosystem" defaultValue="">
                  <option value="">Every ecosystem</option>
                  {ECOSYSTEMS.map((e) => (
                    <option key={e} value={e}>
                      {e}
                    </option>
                  ))}
                </Select>
                <p className="g-hint">The newest reviewed advisories from GitHub, each matched against the package versions your earlier scans found.</p>
              </>
            )}
            {kind === 'import' && (
              <FileDrop
                accept=".json,application/json"
                max={MAX_IMPORT_BYTES}
                file={file}
                onFile={setFile}
                onError={setError}
                title="Drop a saved scan here, or choose one"
                hint="A scan downloaded from Garda, or written by the agent with --out. It is checked before it is kept."
              />
            )}
            {kind === 'package' && (
              <p className="g-hint">
                {needsVersion
                  ? `${ecosystem} has no version lookup, so enter the version you use.`
                  : 'Checks one version against OSV.dev, and the whole package history for context.'}
              </p>
            )}
          </form>
        )}

        {error && (
          <p className="g-error" role="alert">
            <StateIcon state="problem" size={16} />
            <span>{error}</span>
          </p>
        )}
      </div>
      <footer className="g-modal-foot">
        <button type="button" className="g-btn" onClick={onClose}>
          {kind === 'agent' ? 'Done' : 'Cancel'}
        </button>
        {kind !== 'agent' && (
          <button type="submit" form="g-new-form" className="g-btn" data-primary="" disabled={busy}>
            {busy ? 'Starting…' : kind === 'import' ? 'Import' : 'Start scan'}
          </button>
        )}
      </footer>
    </>
  );
}
