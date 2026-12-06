import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { listen, type EventCallback, type UnlistenFn } from '@tauri-apps/api/event';

// ---------------------------------------------------------------------------------------------
// Toast notifications

export interface Toast { id: number; kind: 'info' | 'success' | 'error'; text: string }
const ToastCtx = createContext<(kind: Toast['kind'], text: string) => void>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const next = useRef(1);
  const push = useCallback((kind: Toast['kind'], text: string) => {
    const id = next.current++;
    setToasts(t => [...t, { id, kind, text }]);
    setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), kind === 'error' ? 9000 : 4500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map(t => (
          <div key={t.id} className={`toast ${t.kind}`} onClick={() => setToasts(x => x.filter(y => y.id !== t.id))}>{t.text}</div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

// ---------------------------------------------------------------------------------------------
// Modal & confirmation

export function Modal({ title, children, onClose, wide, tone }: { title: string; children: ReactNode; onClose: () => void; wide?: boolean; tone?: 'danger' }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={`modal ${wide ? 'wide' : ''} ${tone ?? ''}`} role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-head"><strong>{title}</strong><button className="icon" aria-label="Close" onClick={onClose}>✕</button></div>
        <div className="modal-body">{children}</div>
      </div>
    </div>
  );
}

export interface ConfirmRequest {
  title: string;
  body: ReactNode;
  confirmLabel?: string;
  danger?: boolean;
  /** When set, the user must type this exact text (used for production and destructive operations). */
  typeToConfirm?: string;
  extra?: ReactNode;
}

export function ConfirmDialog({ req, onResult }: { req: ConfirmRequest; onResult: (ok: boolean) => void }) {
  const [typed, setTyped] = useState('');
  const ready = !req.typeToConfirm || typed === req.typeToConfirm;
  return (
    <Modal title={req.title} onClose={() => onResult(false)} tone={req.danger ? 'danger' : undefined}>
      <div className="confirm-body">{req.body}</div>
      {req.extra}
      {req.typeToConfirm && (
        <label className="field">Type <code>{req.typeToConfirm}</code> to confirm
          <input aria-label="confirmation text" autoFocus value={typed} onChange={e => setTyped(e.target.value)} />
        </label>
      )}
      <div className="modal-actions">
        <button className="secondary" onClick={() => onResult(false)}>Cancel</button>
        <button className={req.danger ? 'danger' : ''} disabled={!ready} onClick={() => onResult(true)}>{req.confirmLabel ?? 'Confirm'}</button>
      </div>
    </Modal>
  );
}

const ConfirmCtx = createContext<(req: ConfirmRequest) => Promise<boolean>>(async () => false);
export const useConfirm = () => useContext(ConfirmCtx);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<{ req: ConfirmRequest; resolve: (v: boolean) => void }>();
  const confirm = useCallback((req: ConfirmRequest) => new Promise<boolean>(resolve => setPending({ req, resolve })), []);
  return (
    <ConfirmCtx.Provider value={confirm}>
      {children}
      {pending && <ConfirmDialog req={pending.req} onResult={ok => { pending.resolve(ok); setPending(undefined); }} />}
    </ConfirmCtx.Provider>
  );
}

// ---------------------------------------------------------------------------------------------
// Tauri event subscription with correct cleanup (handles unmount before `listen` resolves).

export function useTauriEvent<T>(event: string, handler: EventCallback<T>) {
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => {
    let disposed = false;
    let unlisten: UnlistenFn | undefined;
    listen<T>(event, e => ref.current(e)).then(fn => { if (disposed) fn(); else unlisten = fn; }).catch(() => {});
    return () => { disposed = true; unlisten?.(); };
  }, [event]);
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="empty"><strong>{title}</strong>{children && <p>{children}</p>}</div>;
}

export function Spinner({ label }: { label?: string }) {
  return <span className="spinner" role="progressbar" aria-label={label ?? 'Loading'}><span />{label}</span>;
}

export function EnvBadge({ env }: { env: string }) {
  return <span className={`env env-${env}`}>{env}</span>;
}

export function ErrorBox({ error }: { error?: { code: string; message: string } | string | null }) {
  if (!error) return null;
  const msg = typeof error === 'string' ? error : error.message;
  return <div className="error-box" role="alert">{msg}</div>;
}
