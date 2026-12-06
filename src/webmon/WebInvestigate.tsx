import { useCallback, useEffect, useState } from 'react';
import type { AppError } from '../api';
import { ErrorBox, Spinner } from '../components/ui';
import { LineChart } from '../components/LineChart';
import { type AccessRecord, type IpDetail, type IpInvestigation, type MonitorConfig, type RecordFilter, cleanFilter, fmtClock, fmtTime, pct, webApi } from './api';

function FilterBar({ filter, onChange, monitor, showIp = true }: { filter: RecordFilter; onChange: (f: RecordFilter) => void; monitor: MonitorConfig; showIp?: boolean }) {
  const [draft, setDraft] = useState<RecordFilter>(filter);
  useEffect(() => setDraft(filter), [filter]);
  const set = (k: keyof RecordFilter, v: string) => setDraft(d => ({ ...d, [k]: v }));
  const apply = () => onChange(cleanFilter(draft));
  return (
    <form className="wm-filter" onSubmit={e => { e.preventDefault(); apply(); }} aria-label="Request filters">
      {showIp && <input aria-label="Filter IP" placeholder="IP (exact)" value={draft.ip ?? ''} onChange={e => set('ip', e.target.value)} />}
      <input aria-label="Filter CIDR" placeholder="CIDR e.g. 203.0.113.0/24 or 2001:db8::/32" value={draft.cidr ?? ''} onChange={e => set('cidr', e.target.value)} />
      <select aria-label="Filter method" value={draft.method ?? ''} onChange={e => set('method', e.target.value)}><option value="">Any method</option>{['GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'].map(m => <option key={m}>{m}</option>)}</select>
      <input aria-label="Filter path" placeholder="URL/path contains" value={draft.path ?? ''} onChange={e => set('path', e.target.value)} />
      <input aria-label="Filter status" placeholder="Status 404 or 5xx" value={draft.status ?? ''} onChange={e => set('status', e.target.value)} />
      <input aria-label="Filter user agent" placeholder="User-Agent contains" value={draft.userAgent ?? ''} onChange={e => set('userAgent', e.target.value)} />
      {monitor.vhosts.length > 1 && <select aria-label="Filter virtual host" value={draft.vhost ?? ''} onChange={e => set('vhost', e.target.value)}><option value="">Any vhost</option>{monitor.vhosts.map(v => <option key={v.id} value={v.id}>{v.name}</option>)}</select>}
      <select aria-label="Filter source" value={draft.source ?? ''} onChange={e => set('source', e.target.value)}><option value="">Any source</option>{monitor.sources.filter(s => s.role === 'primary').map(s => <option key={s.id} value={s.id}>{s.label}</option>)}</select>
      <label className="muted">From <input type="datetime-local" aria-label="Filter from" value={draft.from ? toLocal(draft.from) : ''} onChange={e => setDraft(d => ({ ...d, from: e.target.value ? Math.floor(new Date(e.target.value).getTime() / 1000) : undefined }))} /></label>
      <label className="muted">To <input type="datetime-local" aria-label="Filter to" value={draft.to ? toLocal(draft.to) : ''} onChange={e => setDraft(d => ({ ...d, to: e.target.value ? Math.floor(new Date(e.target.value).getTime() / 1000) : undefined }))} /></label>
      <button type="submit">Apply</button>
      <button type="button" className="secondary" onClick={() => { setDraft({}); onChange({}); }}>Clear</button>
    </form>
  );
}

const toLocal = (t: number) => { const d = new Date(t * 1000); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };

export function IpExplorer({ monitor, windowSecs, serverNow, focus, onFocus, onShowRequests }: {
  monitor: MonitorConfig; windowSecs: number; serverNow?: number; focus?: string; onFocus: (ip?: string) => void; onShowRequests: (f: RecordFilter) => void;
}) {
  const [filter, setFilter] = useState<RecordFilter>({});
  const [inv, setInv] = useState<IpInvestigation>();
  const [detail, setDetail] = useState<IpDetail>();
  const [error, setError] = useState<AppError>();
  const [loading, setLoading] = useState(false);
  const effective = useCallback((): RecordFilter => (filter.from || filter.to || !serverNow ? filter : { ...filter, from: serverNow - windowSecs + 1 }), [filter, serverNow, windowSecs]);

  const load = useCallback(async () => {
    setLoading(true);
    try { setInv(await webApi.investigate(monitor.id, effective(), 500)); setError(undefined); } catch (e) { setError(e as AppError); } finally { setLoading(false); }
  }, [monitor.id, effective]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!focus) { setDetail(undefined); return; }
    webApi.ipDetail(monitor.id, focus, effective()).then(setDetail).catch(e => setError(e as AppError));
  }, [focus, monitor.id, effective]);

  return (
    <div className="wm-explorer">
      <FilterBar filter={filter} onChange={setFilter} monitor={monitor} />
      <ErrorBox error={error} />
      {inv && <p className="muted small-text" data-testid="ip-coverage">
        {inv.matchedRecords.toLocaleString()} matching of {inv.scannedRecords.toLocaleString()} records in memory (window {filter.from || filter.to ? 'custom' : `last ${windowSecs / 60} min`}; oldest record in memory {fmtTime(inv.ringOldest)}, capacity {inv.ringCapacity.toLocaleString()}). Labels describe observed evidence only — they are not a maliciousness verdict, and nothing is blocked automatically.
      </p>}
      <div className="grid2 top">
        <div className="panel">
          <h2>Observed IPs {loading && <Spinner label="Loading" />}</h2>
          <table className="dt-table" data-testid="ip-table"><thead><tr><th>IP</th><th className="num">Requests</th><th className="num">/min</th><th className="num">404</th><th className="num">5xx</th><th>Labels</th></tr></thead>
            <tbody>{inv?.rows.map(r => (
              <tr key={r.ip} className={focus === r.ip ? 'selected' : ''} onClick={() => onFocus(r.ip)} style={{ cursor: 'pointer' }}>
                <td className="mono">{r.ip}</td><td className="num">{r.requests.toLocaleString()}</td><td className="num">{r.rpm.toFixed(1)}</td><td className="num">{r.notFound}</td><td className="num">{r.status[5]}</td>
                <td>{r.labels.map(l => <span key={l.label} className="chip warn-chip" title={l.evidence}>{l.label}</span>)}</td>
              </tr>
            ))}</tbody></table>
          {inv?.truncated && <p className="muted small-text">Showing the top 500 addresses by request count.</p>}
        </div>
        <div className="panel" data-testid="ip-detail">
          {!focus ? <p className="muted">Select an IP to investigate.</p> : !detail ? <Spinner label="Loading" /> : !detail.row ? <p className="muted">No requests from {focus} match the current filter.</p> : (
            <>
              <h2 className="mono">{focus}</h2>
              <dl className="wm-facts">
                <dt>Requests</dt><dd>{detail.row.requests.toLocaleString()} ({detail.row.rpm.toFixed(1)}/min over its active span)</dd>
                <dt>First / last seen</dt><dd>{fmtTime(detail.row.firstSeen)} – {fmtClock(detail.row.lastSeen)}</dd>
                <dt>Status</dt><dd>2xx {detail.row.status[2]} · 3xx {detail.row.status[3]} · 4xx {detail.row.status[4]} · 5xx {detail.row.status[5]} · 404 {detail.row.notFound} · 401/403 {detail.row.authFailures}</dd>
                <dt>Burst</dt><dd>max {detail.row.max10s} requests in 10 s · {detail.row.distinctPaths} distinct paths</dd>
                <dt>Error frequency</dt><dd>{pct((detail.row.status[4] + detail.row.status[5]) / Math.max(1, detail.row.requests))} of requests returned 4xx/5xx</dd>
              </dl>
              {detail.row.labels.length > 0 ? (
                <ul className="wm-evidence">{detail.row.labels.map(l => <li key={l.label}><strong>{l.label}</strong> — {l.evidence}</li>)}</ul>
              ) : <p className="muted">No pattern labels: request volume alone is not treated as suspicious.</p>}
              <LineChart title="Request timeline (per minute)" from={(detail.timeline[0]?.[0] ?? 0) - 60} to={(detail.timeline[detail.timeline.length - 1]?.[0] ?? 0) + 120} gapSecs={90} format={v => v.toFixed(0)} height={150}
                series={[{ name: 'requests', color: 'var(--chart-1)', points: detail.timeline.map(t => [t[0] + 30, t[1]] as [number, number]) }, { name: '4xx', color: 'var(--chart-4)', points: detail.timeline.map(t => [t[0] + 30, t[2]] as [number, number]) }, { name: '5xx', color: 'var(--chart-5)', points: detail.timeline.map(t => [t[0] + 30, t[3]] as [number, number]) }]} />
              <div className="grid2">
                <div><h3>Top URLs</h3><table className="dt-table"><tbody>{detail.topPaths.slice(0, 12).map(([p, n]) => <tr key={p}><td className="mono ellipsis" title={p}>{p}</td><td className="num">{n}</td></tr>)}</tbody></table></div>
                <div><h3>User-Agents</h3><table className="dt-table"><tbody>{detail.userAgents.slice(0, 8).map(([u, n]) => <tr key={u}><td className="ellipsis small-text" title={u}>{u}</td><td className="num">{n}</td></tr>)}</tbody></table>
                  <h3>Methods</h3><p>{detail.methods.map(([m, n]) => `${m} ${n}`).join(' · ')}</p></div>
              </div>
              <button className="secondary" onClick={() => onShowRequests({ ip: focus })}>Show this IP's requests</button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export function RequestsView({ monitor, filter, onFilter, windowSecs, serverNow }: { monitor: MonitorConfig; filter: RecordFilter; onFilter: (f: RecordFilter) => void; windowSecs: number; serverNow?: number }) {
  const [page, setPage] = useState<{ records: AccessRecord[]; matched: number; scanned: number; ringOldest?: number | null }>();
  const [error, setError] = useState<AppError>();
  useEffect(() => {
    const eff = filter.from || filter.to || !serverNow ? filter : { ...filter, from: serverNow - windowSecs + 1 };
    webApi.requests(monitor.id, eff, 500).then(p => { setPage(p); setError(undefined); }).catch(e => setError(e as AppError));
  }, [monitor.id, filter, windowSecs, serverNow]);
  const label = (id: string) => monitor.sources.find(s => s.id === id)?.label ?? id;
  return (
    <div>
      <FilterBar filter={filter} onChange={onFilter} monitor={monitor} />
      <ErrorBox error={error} />
      {page && <p className="muted small-text" data-testid="req-count">{page.matched.toLocaleString()} matching requests among {page.scanned.toLocaleString()} recent records in memory (oldest {fmtTime(page.ringOldest)}); newest first, showing {page.records.length}. Query values for sensitive parameters are redacted.</p>}
      <div className="dt-scroll">
        <table className="dt-table" data-testid="req-table"><thead><tr><th>Time</th><th>Client</th><th>Method</th><th>Path</th><th className="num">Status</th><th className="num">Bytes</th><th className="num">Duration</th><th>User-Agent</th><th>Source</th></tr></thead>
          <tbody>{page?.records.map((r, i) => (
            <tr key={i}><td className="small-text">{fmtClock(r.ts)}</td><td className="mono" title={r.forwardedUsed ? `via trusted proxy ${r.peer}` : undefined}>{r.client}{r.forwardedUsed ? ' ⇄' : ''}</td><td>{r.method}</td>
              <td className="mono ellipsis" title={`${r.path ?? ''}${r.query ? `?${r.query}` : ''}`}>{r.path}{r.query ? `?${r.query}` : ''}</td>
              <td className={`num ${r.status && r.status >= 500 ? 'crit' : r.status && r.status >= 400 ? 'warn' : ''}`}>{r.status ?? '—'}</td><td className="num">{r.bytes ?? '—'}</td>
              <td className="num">{r.durationUs != null ? `${(r.durationUs / 1000).toFixed(0)} ms` : 'n/a'}</td><td className="ellipsis small-text" title={r.userAgent ?? ''}>{r.userAgent ?? '—'}</td><td className="small-text">{label(r.sourceId)}</td></tr>
          ))}</tbody></table>
      </div>
    </div>
  );
}
