import { useEffect, useRef, useState } from 'react';
import { SshTerminal } from '../components/SshTerminal';
import { useSessions } from '../state';
import { Empty, useToast } from '../components/ui';
import { aiContext } from '../aiContext';

interface Tab { key: string; sessionId: string; label: string; closed?: boolean }
let tabSeq = 1;

/** Kept mounted while hidden so shells survive page switches. Supports several terminals per session. */
export function TerminalPage({ visible }: { visible: boolean }) {
  const { sessions, active } = useSessions();
  const [tabs, setTabs] = useState<Tab[]>([]);
  const [current, setCurrent] = useState<string>();
  const writers = useRef(new Map<string, { write: (d: string) => void; selection: () => string }>());
  const toast = useToast();

  // Open a first terminal for each newly active session; drop tabs whose session ended.
  useEffect(() => {
    setTabs(t => t.filter(tab => sessions.some(s => s.sessionId === tab.sessionId)));
  }, [sessions]);
  useEffect(() => {
    if (active && visible && !tabs.some(t => t.sessionId === active.sessionId)) addTab();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active?.sessionId, visible]);

  // AI assistant "insert into terminal": text is typed at the prompt but NOT executed (no newline).
  useEffect(() => {
    const onInsert = (e: Event) => {
      const text = (e as CustomEvent<string>).detail;
      const key = current ?? tabs.find(t => t.sessionId === active?.sessionId)?.key;
      if (key) writers.current.get(key)?.write(text);
    };
    window.addEventListener('sp-terminal-insert', onInsert);
    return () => window.removeEventListener('sp-terminal-insert', onInsert);
  }, [current, tabs, active?.sessionId]);

  function addTab() {
    if (!active) return;
    const key = `tab-${tabSeq++}`;
    const n = tabs.filter(t => t.sessionId === active.sessionId).length + 1;
    setTabs(t => [...t, { key, sessionId: active.sessionId, label: `${active.username}@${active.host}${n > 1 ? ` (${n})` : ''}` }]);
    setCurrent(key);
  }
  const closeTab = (key: string) => {
    writers.current.delete(key);
    setTabs(t => t.filter(x => x.key !== key));
    if (current === key) setCurrent(undefined);
  };

  const shown = tabs.filter(t => t.sessionId === active?.sessionId);
  const selected = shown.find(t => t.key === current) ?? shown[0];
  if (!active) return !visible ? null : <section className="page"><Empty title="No active SSH session">Select a server profile in the sidebar and click Connect.</Empty></section>;
  return (
    <section className="page terminal-page" style={{ display: visible ? undefined : 'none' }}>
      <div className="tabbar">
        {shown.map(t => (
          <div key={t.key} className={`tab ${selected?.key === t.key ? 'selected' : ''}`} onClick={() => setCurrent(t.key)}>
            <span className={t.closed ? 'warn' : 'ok'}>●</span> {t.label}
            <button className="icon" aria-label="Close terminal" onClick={e => { e.stopPropagation(); closeTab(t.key); }}>✕</button>
          </div>
        ))}
        <button className="secondary small" onClick={addTab}>+ New terminal</button>
        <button className="secondary small" onClick={() => {
          const key = selected?.key;
          const text = key ? writers.current.get(key)?.selection().trim() : '';
          if (!text) { toast('info', 'Select terminal output with the mouse first, then click Attach selection to AI.'); return; }
          aiContext.add('terminal', `terminal output (${active?.username}@${active?.host})`, text);
          toast('info', 'Selected terminal output attached to AI context. Review it in the Assistant before sending.');
        }}>Attach selection to AI</button>
        <span className="hint">Ctrl+C interrupts · resize follows the window</span>
      </div>
      <div className="terms">
        {tabs.map(t => (
          <div key={t.key} className="term-slot" style={{ display: t.key === selected?.key && visible ? 'flex' : 'none' }}>
            <SshTerminal
              sessionId={t.sessionId}
              visible={visible && t.key === selected?.key}
              onReady={w => writers.current.set(t.key, w)}
              onClosed={() => setTabs(all => all.map(x => (x.key === t.key ? { ...x, closed: true } : x)))}
            />
          </div>
        ))}
      </div>
    </section>
  );
}
