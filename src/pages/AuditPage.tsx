import { useCallback, useEffect, useState } from 'react';
import { api, formatDate, type AppError, type AuditFilter, type AuditRecord } from '../api';
import { ErrorBox, useToast } from '../components/ui';
import { DataTable } from '../components/DataTable';

const PRESETS: [string, number | 'today'][] = [['Today', 'today'], ['Last 24 hours', 86400], ['Last 7 days', 604800], ['Last 30 days', 2592000]];
const toInput = (t: number) => { const d = new Date(t * 1000); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };
const fromInput = (v: string) => (v ? Math.floor(new Date(v).getTime() / 1000) : undefined);

export function AuditPage() {
  const toast = useToast();
  const [from, setFrom] = useState(''); const [to, setTo] = useState('');
  const [action, setAction] = useState(''); const [target, setTarget] = useState('');
  const [outcome, setOutcome] = useState(''); const [keyword, setKeyword] = useState('');
  const [rows, setRows] = useState<AuditRecord[]>([]); const [total, setTotal] = useState(0); const [actions, setActions] = useState<string[]>([]);
  const [error, setError] = useState<AppError>();
  const filter = (): AuditFilter => ({ from: fromInput(from), to: fromInput(to), action: action || undefined, target: target || undefined, outcome: outcome || undefined, keyword: keyword || undefined });
  const load = useCallback(async () => {
    try { const r = await api.auditQuery(filter(), 0, 5000); setRows(r.records); setTotal(r.total); setActions(r.actions); setError(undefined); } catch (e) { setError(e as AppError); }
  }, [from, to, action, target, outcome, keyword]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load(); }, [load]);
  const preset = (p: number | 'today') => {
    const now = Math.floor(Date.now() / 1000);
    const start = p === 'today' ? Math.floor(new Date(new Date().setHours(0, 0, 0, 0)).getTime() / 1000) : now - p;
    setFrom(toInput(start)); setTo('');
  };
  const exportCsv = async () => { try { const p = await api.auditExportCsv(filter()); if (p) toast('success', `Audit exported to ${p}`); } catch (e) { toast('error', (e as AppError).message); } };
  return (
    <section className="page">
      <div className="page-head"><div><h1>Audit log</h1><p className="sub">Append-only local record; secrets are redacted before writing. Times shown in {Intl.DateTimeFormat().resolvedOptions().timeZone}; CSV uses UTC.</p></div>
        <div className="row"><button className="secondary" onClick={load}>Refresh</button><button onClick={exportCsv}>Export CSV (all matching)</button></div></div>
      <div className="row wrap toolbar">
        {PRESETS.map(([l, p]) => <button key={l} className="secondary small" onClick={() => preset(p)}>{l}</button>)}
        <label className="muted">From <input type="datetime-local" value={from} onChange={e => setFrom(e.target.value)} /></label>
        <label className="muted">To <input type="datetime-local" value={to} onChange={e => setTo(e.target.value)} /></label>
        <select value={action} onChange={e => setAction(e.target.value)} aria-label="Action"><option value="">All actions</option>{actions.map(a => <option key={a}>{a}</option>)}</select>
        <input placeholder="Target / server" value={target} onChange={e => setTarget(e.target.value)} />
        <select value={outcome} onChange={e => setOutcome(e.target.value)} aria-label="Outcome"><option value="">Any outcome</option><option value="ok">ok</option><option value="failed">failed / rejected</option></select>
        <input placeholder="Keyword" value={keyword} onChange={e => setKeyword(e.target.value)} />
        <span className="muted">{total.toLocaleString()} matching</span>
      </div>
      <ErrorBox error={error} />
      <DataTable rows={rows} rowKey={(r, i) => `${r.timestamp}-${i}`} pageSize={100} dense columns={[
        { key: 't', header: 'Time', width: 170, value: r => r.timestamp, render: r => formatDate(r.timestamp) },
        { key: 'a', header: 'Action', width: 150, value: r => r.action, render: r => <span className="mono">{r.action}</span> },
        { key: 'g', header: 'Target', value: r => r.target },
        { key: 'o', header: 'Outcome', width: 120, value: r => r.outcome, render: r => <span className={r.outcome === 'ok' ? 'ok' : 'warn'}>{r.outcome}</span> },
        { key: 'd', header: 'Details', value: r => r.detail, render: r => <span className="muted mono">{r.detail}</span> },
      ]} />
    </section>
  );
}
