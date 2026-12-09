import {
  BoxBoldDuotone,
  ChevronUpDownLinear,
  CodeBoldDuotone,
  DocumentTextBoldDuotone,
  GlobalBoldDuotone,
  ImportBoldDuotone,
  LaptopBoldDuotone,
  Radar2BoldDuotone,
  ShieldWarningBoldDuotone,
  UploadMinimalisticBoldDuotone,
} from '@emiluzelac/icona';
import { type ComponentType, type DragEvent, type FormEvent, type InputHTMLAttributes, type KeyboardEvent, type ReactNode, useEffect, useId, useState } from 'react';
import { DEPS_DEV_SYSTEM, ECOSYSTEMS, MAX_UPLOAD_BYTES, SUPPORTED_FILES } from '../../core/catalog.ts';
import { canSearch, type PackageSuggestion, shortCount } from '../../core/packageSearch.ts';
import type { ScanRequest } from '../../core/requests.ts';
import type { InventorySize } from '../../core/types.ts';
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
  { id: 'dns', name: 'Domain', what: 'SPF, DKIM, DMARC, mail servers, DNSSEC', Icon: Radar2BoldDuotone },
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
          <ChevronUpDownLinear size={16} />
        </span>
      </span>
    </div>
  );
}

/**
 * The package name, with the registry's matches as you type (a combobox). A bare name is often
 * someone else's package, so each match shows its scope, version and downloads.
 */
function PackageName({ backend, ecosystem, before, after }: { backend: Backend; ecosystem: string; before: ReactNode; after: ReactNode }) {
  const id = useId();
  const listId = `${id}-list`;
  const [value, setValue] = useState('');
  const [items, setItems] = useState<PackageSuggestion[]>([]);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const [status, setStatus] = useState<'idle' | 'loading' | 'error'>('idle');
  const searchable = canSearch(ecosystem);

  useEffect(() => {
    const q = value.trim();
    if (!searchable || q.length < 2) {
      setItems([]);
      setStatus('idle');
      return;
    }
    const ctl = new AbortController();
    const timer = setTimeout(() => {
      setStatus('loading');
      backend.searchPackages(ecosystem, q, ctl.signal).then(
        (found) => {
          setItems(found);
          setActive(-1);
          setStatus('idle');
        },
        () => !ctl.signal.aborted && setStatus('error')
      );
    }, 220);
    return () => {
      clearTimeout(timer);
      ctl.abort();
    };
  }, [backend, ecosystem, searchable, value]);

  const shown = open && items.length > 0;
  const pick = (s: PackageSuggestion) => {
    setValue(s.name);
    setOpen(false);
    setActive(-1);
  };
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (!items.length) return;
      e.preventDefault();
      setOpen(true);
      setActive((a) => (e.key === 'ArrowDown' ? (a + 1) % items.length : a <= 0 ? items.length - 1 : a - 1));
    } else if (e.key === 'Enter' && shown && active >= 0) {
      e.preventDefault();
      pick(items[active]);
    } else if (e.key === 'Escape' && shown) {
      // Closes the list, not the dialog.
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
      setActive(-1);
    }
  };

  return (
    <>
      <div className="g-row3">
        {before}
        <div className="g-field">
          <label htmlFor={id} className="g-sr">
            Package name
          </label>
          <input
            id={id}
            name="name"
            className="g-input"
            placeholder={ecosystem === 'npm' ? 'Package name, e.g. @scope/name or lodash' : 'Package name, e.g. lodash'}
            required
            autoFocus
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            autoComplete="off"
            role={searchable ? 'combobox' : undefined}
            aria-autocomplete={searchable ? 'list' : undefined}
            aria-expanded={searchable ? shown : undefined}
            aria-controls={searchable ? listId : undefined}
            aria-activedescendant={shown && active >= 0 && active < items.length ? `${listId}-${active}` : undefined}
            value={value}
            onChange={(e) => {
              setValue(e.currentTarget.value);
              setOpen(true);
            }}
            onFocus={() => setOpen(true)}
            onBlur={() => setOpen(false)}
            onKeyDown={onKey}
          />
        </div>
        {after}
      </div>
      <PackageList id={listId} items={shown ? items : []} active={active} onPick={pick} />
      <span className="g-sr" aria-live="polite">
        {status === 'error' ? 'The registry did not answer; type the full name.' : shown ? `${items.length} packages match.` : ''}
      </span>
    </>
  );
}

/** Rendered under the whole row, so long names and descriptions have the dialog's width. */
function PackageList({ id, items, active, onPick }: { id: string; items: PackageSuggestion[]; active: number; onPick: (s: PackageSuggestion) => void }) {
  return (
    <ul id={id} role="listbox" aria-label="Matching packages" className="g-combo" hidden={items.length === 0}>
      {items.map((s, i) => (
        <li
          key={s.name}
          id={`${id}-${i}`}
          role="option"
          aria-selected={i === active}
          className="g-combo-o"
          // Keeps focus in the text box, so picking does not close the list first.
          onPointerDown={(e) => e.preventDefault()}
          onClick={() => onPick(s)}
        >
          <span className="g-combo-n">{s.name}</span>
          {s.version && <span className="g-combo-v g-num">{s.version}</span>}
          {s.downloads !== null && (
            <span className="g-combo-dl">
              <span className="g-num">{shortCount(s.downloads)}</span> {s.period === 'a month' ? 'a month' : s.period === 'in 90 days' ? 'in 90 days' : 'downloads'}
            </span>
          )}
          {s.description && <span className="g-combo-d">{s.description}</span>}
        </li>
      ))}
    </ul>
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
  /** What the advisory feed could match against; null while it is counted. */
  const [inventory, setInventory] = useState<InventorySize | null>(null);
  useEffect(() => {
    let stop = false;
    backend.inventory().then(
      (size) => !stop && setInventory(size),
      () => !stop && setInventory({ versions: 0, scans: 0 })
    );
    return () => {
      stop = true;
    };
  }, [backend]);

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
            // The feed only matches advisories to package versions earlier scans found, so it stays
            // off until the count is in and is not zero.
            const noInventory = id === 'advisories' && inventory !== null && inventory.versions === 0;
            const off = (needsServer && !server) || (id === 'advisories' && (inventory === null || inventory.versions === 0));
            return (
              <label key={id} className="g-kind" data-off={off || undefined}>
                <input type="radio" name="kind" className="g-sr" value={id} checked={kind === id} disabled={off} onChange={() => choose(id)} />
                <Icon size={24} aria-hidden={true} />
                <span className="g-kind-n">{name}</span>
                <span className="g-kind-w">{needsServer && !server ? 'Needs a Garda server' : noInventory ? 'Needs package versions from earlier scans' : what}</span>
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
                accept=".json,.lock,.yaml,.yml,.txt,.in,.toml,.mod"
                max={MAX_UPLOAD_BYTES}
                file={file}
                onFile={setFile}
                onError={setError}
                title="Drop a lockfile or manifest here, or choose one"
                hint={`${SUPPORTED_FILES.slice(0, 6).join(', ')} and ${SUPPORTED_FILES.length - 6} more. Only names and versions leave ${server ? 'the server' : 'this browser'}.`}
              />
            )}
            {kind === 'package' && (
              <PackageName
                key="pkg"
                backend={backend}
                ecosystem={ecosystem}
                before={
                  <Select name="ecosystem" label="Ecosystem" defaultValue={ecosystem} onChange={setEcosystem}>
                    {ECOSYSTEMS.map((e) => (
                      <option key={e} value={e}>
                        {e}
                      </option>
                    ))}
                  </Select>
                }
                after={<Field name="version" label={needsVersion ? 'Version' : 'Version (latest if empty)'} required={needsVersion} />}
              />
            )}
            {kind === 'github' && (
              <Field
                key="gh"
                name="repository"
                label="owner/name or a github.com address"
                required
                autoFocus
                hint={`${server ? 'Public repositories, and private ones if this server has a GITHUB_TOKEN that can read them.' : 'Public repositories.'} Garda reads the settings, the top-level files and the dependency file at the root.`}
              />
            )}
            {kind === 'dns' && (
              <Field
                key="dns"
                name="domain"
                label="example.com"
                required
                autoFocus
                hint="Read through Google Public DNS: SPF and every record it includes, DKIM at the selectors the big mail services use, DMARC and its report addresses, mail servers with MTA-STS, DANE and TLS-RPT, name servers, CAA and DNSSEC."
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
                <p className="g-hint">
                  The 30 newest reviewed advisories from GitHub, each matched against{' '}
                  {inventory
                    ? `the ${inventory.versions} package version${inventory.versions === 1 ? '' : 's'} your ${inventory.scans === 1 ? 'earlier scan' : `${inventory.scans} earlier scans`} found`
                    : 'the package versions your earlier scans found'}
                  . An advisory becomes a finding only when OSV.dev confirms it affects a version you have.
                </p>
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
