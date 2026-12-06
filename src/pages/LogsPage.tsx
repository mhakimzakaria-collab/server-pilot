import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, formatBytes, type AppError, type LogLine, type LogSource } from '../api';
import { Empty, ErrorBox, Modal, Spinner, useTauriEvent, useToast } from '../components/ui';
import { ExportMenu, Skeleton } from '../components/DataTable';
import { useSessions } from '../state';
import { filterByTime } from '../domain/logs';
import { aiContext } from '../aiContext';

const MAX_LINES = 20000;
const AI_MAX_LINES = 400;

export function LogsPage() {
  const { active } = useSessions();
  const toast = useToast();
  const [sources, setSources] = useState<LogSource[]>();
  const [sourceFilter, setSourceFilter] = useState('');
  const [selected, setSelected] = useState<string>();
  const [lines, setLines] = useState<LogLine[]>([]);
  const [offset, setOffset] = useState(0);
  const [count, setCount] = useState(500);
  const [search, setSearch] = useState('');
  const [serverSearch, setServerSearch] = useState('');
  const [loadedSearch, setLoadedSearch] = useState('');
  const [ignoreCase, setIgnoreCase] = useState(true);
  const [unit, setUnit] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [error, setError] = useState<string>();
  const [loading, setLoading] = useState(false);
  const [followId, setFollowId] = useState<string>();
  const [multiline, setMultiline] = useState(true);
  const [exporting, setExporting] = useState<string>();
  const [serverTail, setServerTail] = useState<number>();
  const followRef = useRef<string | undefined>(undefined);
  followRef.current = followId;
  const view = useRef<HTMLPreElement>(null);
  const sessionId = active?.sessionId;

  useEffect(() => {
    setSources(undefined); setSelected(undefined); setLines([]); setError(undefined);
    if (sessionId) api.listLogs(sessionId).then(setSources).catch(e => { setSources([]); setError((e as AppError).message); });
  }, [sessionId]);
  useEffect(() => () => { if (followRef.current) api.stopFollow(followRef.current).catch(() => {}); }, []);

  const load = useCallback(async (path: string, skip: number, append: boolean) => {
    if (!sessionId) return;
    setLoading(true); setError(undefined);
    try {
      const chunk = await api.readLog(sessionId, { path, lines: count, offsetFromEnd: skip, search: serverSearch || undefined, ignoreCase, unit: unit || undefined });
      if (chunk.error) { setError(chunk.error); setLines([]); return; }
      setLines(prev => (append ? [...chunk.lines, ...prev] : chunk.lines).slice(-MAX_LINES));
      setOffset(skip); setLoadedSearch(serverSearch);
      if (!append) setTimeout(() => view.current?.scrollTo(0, view.current.scrollHeight), 0);
    } catch (e) { setError((e as AppError).message); } finally { setLoading(false); }
  }, [sessionId, count, serverSearch, ignoreCase, unit]);

  const open = async (path: string) => {
    if (followId) { await api.stopFollow(followId).catch(() => {}); setFollowId(undefined); }
    setSelected(path);
    load(path, 0, false);
  };

  useTauriEvent<{ followId: string; data: string }>('log-follow-output', e => {
    if (e.payload.followId !== followRef.current) return;
    const incoming = e.payload.data.split('\n').filter((l, i, a) => l.length > 0 || i < a.length - 1).map(text => ({ n: null, text }));
    setLines(prev => [...prev, ...incoming].slice(-MAX_LINES));
    const el = view.current;
    if (el && el.scrollHeight - el.scrollTop - el.clientHeight < 80) setTimeout(() => el.scrollTo(0, el.scrollHeight), 0);
  });
  useTauriEvent<{ followId: string }>('log-follow-closed', e => { if (e.payload.followId === followRef.current) setFollowId(undefined); });

  const toggleFollow = async () => {
    if (!sessionId || !selected) return;
    if (followId) { await api.stopFollow(followId).catch(() => {}); setFollowId(undefined); return; }
    try { setFollowId(await api.startFollow(sessionId, selected)); } catch (e) { setError((e as AppError).message); }
  };

  const shown = useMemo(() => {
    const byTime = filterByTime(lines.map(l => l.text), from ? new Date(from).getTime() : undefined, to ? new Date(to).getTime() : undefined);
    const keep = new Set(byTime);
    const needle = search.toLowerCase();
    return lines.filter(l => (!from && !to ? true : keep.has(l.text)) && (!needle || l.text.toLowerCase().includes(needle)));
  }, [lines, search, from, to]);
  const filtered = search !== '' || from !== '' || to !== '';

  const exportLines = async (scope: 'loaded' | 'filtered') => {
    if (!selected) return;
    setExporting(scope);
    try {
      const p = await api.exportLogLines(selected, scope, scope === 'loaded' ? lines : shown, multiline);
      if (p) toast('success', `${scope === 'loaded' ? 'Loaded' : 'Filtered'} lines exported to ${p}`);
    } catch (e) { toast('error', (e as AppError).message); } finally { setExporting(undefined); }
  };
  const exportServer = async (mode: 'search' | 'tail', n?: number) => {
    if (!sessionId || !selected) return;
    setExporting(mode); setServerTail(undefined);
    try {
      const r = await api.exportLogServer(sessionId, { path: selected, mode, search: mode === 'search' ? loadedSearch : undefined, ignoreCase, lines: n ?? 0, unit: unit || undefined }, multiline);
      if (r.path) toast('success', `Server-side export: ${r.lines.toLocaleString()} line(s) → ${r.entries.toLocaleString()} entr(ies)${r.truncated ? ' (stopped at the 2,000,000-line limit)' : ''}. Saved to ${r.path}`);
    } catch (e) { toast('error', (e as AppError).message); } finally { setExporting(undefined); }
  };

  const attachToAi = () => {
    if (!selected) return;
    const sel = window.getSelection()?.toString().trim();
    const fromSelection = !!sel && !!view.current?.contains(window.getSelection()?.anchorNode ?? null);
    const text = fromSelection ? sel! : shown.slice(-AI_MAX_LINES).map(l => (l.n ? `${l.n}: ${l.text}` : l.text)).join('\n');
    if (!text) { toast('info', 'Nothing to attach.'); return; }
    const label = `${fromSelection ? 'selected' : `last ${Math.min(AI_MAX_LINES, shown.length)} ${filtered ? 'filtered ' : ''}`} log lines · ${selected}`;
    aiContext.add('logs', label, text);
    toast('info', `Attached to AI context (${label}). Review it in the Assistant before sending.`);
  };

  if (!active) return <section className="page"><Empty title="No active SSH session">Connect to a server to browse its logs.</Empty></section>;
  const visibleSources = (sources ?? []).filter(s => !sourceFilter || s.path.includes(sourceFilter));
  return (
    <section className="page logs-page">
      <aside className="log-sources">
        <input placeholder="Filter log files" value={sourceFilter} onChange={e => setSourceFilter(e.target.value)} aria-label="Filter log files" />
        {!sources && <Skeleton rows={8} />}
        {sources && sources.length === 0 && <p className="muted pad">No readable log files found under /var/log.</p>}
        {visibleSources.map(s => (
          <button key={s.path} className={`log-source ${selected === s.path ? 'selected' : ''}`} onClick={() => open(s.path)} title={s.path}>
            <span>{s.kind === 'journal' ? 'systemd journal' : s.path.replace('/var/log/', '')}</span>
            {s.kind === 'file' && <small>{formatBytes(s.size)}</small>}
          </button>
        ))}
        <button className="secondary small" onClick={() => { const p = window.prompt('Absolute path of a log file'); if (p) open(p); }}>Open other path…</button>
      </aside>
      <div className="log-main">
        <div className="row wrap log-toolbar">
          <strong className="mono ellipsis" title={selected}>{selected ?? 'Select a log'}</strong>
          {selected === 'journal' && <input placeholder="unit (e.g. sshd)" value={unit} onChange={e => setUnit(e.target.value)} aria-label="Journal unit" />}
          <label>Lines <select value={count} onChange={e => setCount(Number(e.target.value))}>{[200, 500, 2000, 10000].map(n => <option key={n}>{n}</option>)}</select></label>
          <input placeholder="Server-side search (grep -F)" value={serverSearch} onChange={e => setServerSearch(e.target.value)} onKeyDown={e => { if (e.key === 'Enter' && selected) load(selected, 0, false); }} aria-label="Server-side search" />
          <label className="check"><input type="checkbox" checked={ignoreCase} onChange={e => setIgnoreCase(e.target.checked)} /> Ignore case</label>
          <button className="secondary small" disabled={!selected || loading} onClick={() => selected && load(selected, 0, false)}>{loading ? <Spinner /> : 'Load'}</button>
          <button className="secondary small" disabled={!selected || loading || !!followId} onClick={() => selected && load(selected, offset + count, true)}>Load earlier</button>
          <button className={followId ? 'danger small' : 'small'} disabled={!selected} onClick={toggleFollow}>{followId ? 'Stop following' : 'Follow (tail -F)'}</button>
        </div>
        <div className="row wrap log-toolbar">
          <input placeholder="Filter loaded lines" value={search} onChange={e => setSearch(e.target.value)} aria-label="Filter loaded lines" />
          <label>From <input type="datetime-local" value={from} onChange={e => setFrom(e.target.value)} /></label>
          <label>To <input type="datetime-local" value={to} onChange={e => setTo(e.target.value)} /></label>
          <span className="muted">{shown.length.toLocaleString()} / {lines.length.toLocaleString()} lines{loadedSearch ? ` · server search "${loadedSearch}"` : ''}</span>
          <span className="spacer" />
          <label className="check" title="Group continuation lines (e.g. stack traces) with the preceding timestamped entry"><input type="checkbox" checked={multiline} onChange={e => setMultiline(e.target.checked)} /> Multiline entries</label>
          <button className="secondary small" disabled={!selected || !lines.length} onClick={attachToAi}>Attach to AI</button>
          <ExportMenu disabled={!selected || !!exporting} label={exporting ? 'Exporting…' : 'Export CSV'} items={[
            { label: `Loaded lines (${lines.length.toLocaleString()} in view)`, onClick: () => exportLines('loaded'), disabled: !lines.length },
            { label: `Filtered lines (${shown.length.toLocaleString()} after local filters)`, onClick: () => exportLines('filtered'), disabled: !filtered || !shown.length },
            { label: loadedSearch ? `Full server-side search result for "${loadedSearch}"` : 'Full server-side search result (run a server search first)', onClick: () => exportServer('search'), disabled: !loadedSearch },
            { label: 'Last N lines from the server…', onClick: () => setServerTail(50000) },
          ]} />
        </div>
        <ErrorBox error={error} />
        {loading && !lines.length && <Skeleton rows={10} />}
        <pre className="log" ref={view} tabIndex={0} aria-label="Log content">{shown.map((l, i) => (
          <div key={i} className={/\b(error|crit|fatal|emerg|alert|fail(ed)?)\b/i.test(l.text) ? 'crit' : /\bwarn(ing)?\b/i.test(l.text) ? 'warn' : ''}>
            {l.n != null && <span className="ln">{l.n}</span>}{l.text}
          </div>
        ))}</pre>
      </div>
      {serverTail !== undefined && (
        <Modal title="Export last N lines from the server" onClose={() => setServerTail(undefined)}>
          <p>Reads the last N lines of <code>{selected}</code> on the server and streams them straight into a CSV with real line numbers. Nothing is limited to what is loaded in this window.</p>
          <label className="field">Number of lines (max 2,000,000)<input type="number" min={1} max={2000000} value={serverTail} onChange={e => setServerTail(Number(e.target.value))} /></label>
          <div className="modal-actions"><button className="secondary" onClick={() => setServerTail(undefined)}>Cancel</button><button onClick={() => exportServer('tail', Math.max(1, Math.min(2000000, serverTail)))}>Export</button></div>
        </Modal>
      )}
    </section>
  );
}
