import { useEffect, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { api, type AppError } from '../api';
import { useTauriEvent } from './ui';
import { terminalTheme, theme as appTheme, resolve } from '../theme';

type Output = { terminalId: string; data: string };

/** One interactive PTY channel. The terminal id is backend-generated and scoped to this component. */
export function SshTerminal({ sessionId, visible, onClosed, onReady }: {
  sessionId: string; visible: boolean; onClosed: (exitStatus?: number | null) => void; onReady?: (handle: { write: (data: string) => void; selection: () => string }) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | undefined>(undefined);
  const fit = useRef<FitAddon | undefined>(undefined);
  const terminalId = useRef<string | undefined>(undefined);
  const buffered = useRef<string[]>([]);
  const onClosedRef = useRef(onClosed);
  onClosedRef.current = onClosed;
  const [state, setState] = useState<'opening' | 'open' | 'closed' | 'failed'>('opening');
  const [error, setError] = useState<string>();

  useTauriEvent<Output>('ssh-terminal-output', e => {
    if (e.payload.terminalId === terminalId.current) term.current?.write(e.payload.data);
    else if (!terminalId.current) buffered.current.push(JSON.stringify(e.payload));
  });
  useTauriEvent<{ terminalId: string; exitStatus?: number | null }>('ssh-terminal-closed', e => {
    if (e.payload.terminalId === terminalId.current) {
      setState('closed');
      term.current?.write('\r\n\x1b[33m[session closed]\x1b[0m\r\n');
      onClosedRef.current(e.payload.exitStatus);
    }
  });

  useEffect(() => {
    let disposed = false;
    const t = new Terminal({
      cursorBlink: true, fontFamily: 'Cascadia Mono, Consolas, monospace', fontSize: 14, scrollback: 10000,
      theme: terminalTheme(resolve(appTheme.get())),
    });
    const f = new FitAddon();
    t.loadAddon(f);
    t.open(host.current!);
    term.current = t; fit.current = f;
    try { f.fit(); } catch { /* hidden */ }
    const cols = Math.max(t.cols, 20), rows = Math.max(t.rows, 5);
    api.openTerminal(sessionId, cols, rows).then(id => {
      if (disposed) { api.closeTerminal(id).catch(() => {}); return; }
      terminalId.current = id;
      for (const raw of buffered.current) { const p = JSON.parse(raw) as Output; if (p.terminalId === id) t.write(p.data); }
      buffered.current = [];
      setState('open');
      t.focus();
      onReady?.({ write: data => { api.writeTerminal(id, data).catch(() => {}); }, selection: () => t.getSelection() });
    }).catch((e: AppError) => { setError(e.message); setState('failed'); });
    const input = t.onData(data => { if (terminalId.current) api.writeTerminal(terminalId.current, data).catch((e: AppError) => setError(e.message)); });
    const resized = t.onResize(({ cols, rows }) => { if (terminalId.current) api.resizeTerminal(terminalId.current, cols, rows).catch(() => {}); });
    const observer = new ResizeObserver(() => { try { if (host.current?.offsetParent) f.fit(); } catch { /* ignore */ } });
    observer.observe(host.current!);
    return () => {
      disposed = true;
      observer.disconnect(); input.dispose(); resized.dispose();
      if (terminalId.current) api.closeTerminal(terminalId.current).catch(() => {});
      terminalId.current = undefined;
      t.dispose();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId]);

  // Live theme switching: only xterm options change; the PTY channel and SSH session are untouched.
  useEffect(() => appTheme.subscribe(() => { if (term.current) term.current.options.theme = terminalTheme(resolve(appTheme.get())); }), []);

  useEffect(() => { if (visible) setTimeout(() => { try { fit.current?.fit(); term.current?.focus(); } catch { /* ignore */ } }, 0); }, [visible]);

  return (
    <div className="xterm-wrap">
      {state === 'opening' && <div className="term-status">Opening secure shell…</div>}
      {error && <div className="error-box" role="alert">{error}</div>}
      <div ref={host} className="xterm-host" data-state={state} />
    </div>
  );
}
