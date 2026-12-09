import { CloseBoldDuotone } from '@emiluzelac/icona';
import { type MouseEvent, type ReactNode, useEffect, useRef } from 'react';

interface ModalProps {
  open: boolean;
  onClose: () => void;
  labelledBy: string;
  /** `sheet` rises from the bottom on phones; `alert` stays a small centered box everywhere. */
  variant?: 'sheet' | 'alert';
  className?: string;
  children: ReactNode;
}

/**
 * A native modal dialog: focus moves in and is trapped, Escape and a click outside close it, and
 * the page behind is inert. Children are rendered only while open, so every opening starts fresh.
 */
export function Modal({ open, onClose, labelledBy, variant = 'sheet', className, children }: ModalProps) {
  const ref = useRef<HTMLDialogElement | null>(null);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);

  // closedby="any" does this where supported. The inner box fills the dialog, so a click that
  // lands on the dialog element itself came from the backdrop.
  const onBackdrop = (e: MouseEvent<HTMLDialogElement>) => {
    if (e.target === e.currentTarget) e.currentTarget.close();
  };

  return (
    <dialog
      ref={ref}
      className={`g-modal${className ? ` ${className}` : ''}`}
      data-variant={variant}
      aria-labelledby={labelledBy}
      onClose={onClose}
      onClick={onBackdrop}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      {open && <div className="g-modal-in">{children}</div>}
    </dialog>
  );
}

/** The bare close control every dialog and drawer carries in its top right corner. */
export function CloseButton({ autoFocus = false }: { autoFocus?: boolean }) {
  return (
    <form method="dialog" className="g-x">
      <button type="submit" className="g-icon-b" aria-label="Close" title="Close" autoFocus={autoFocus}>
        <CloseBoldDuotone size={20} aria-hidden="true" />
      </button>
    </form>
  );
}

/** A yes/no question before something that cannot be undone. */
export function ConfirmDialog({
  open,
  title,
  body,
  confirmWord,
  busy,
  error,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  body: ReactNode;
  confirmWord: string;
  busy?: boolean;
  error?: string | null;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <Modal open={open} onClose={onClose} labelledBy="g-confirm-h" variant="alert">
      <header className="g-panel-h">
        <h1 id="g-confirm-h" className="g-ptitle">
          {title}
        </h1>
      </header>
      <div className="g-modal-body">
        <p className="g-copy">{body}</p>
        {error && (
          <p className="g-error" role="alert">
            {error}
          </p>
        )}
      </div>
      <footer className="g-modal-foot">
        <form method="dialog">
          <button type="submit" className="g-btn" autoFocus>
            Cancel
          </button>
        </form>
        <button type="button" className="g-btn" data-danger="" disabled={busy} onClick={onConfirm}>
          {busy ? 'Working…' : confirmWord}
        </button>
      </footer>
    </Modal>
  );
}
