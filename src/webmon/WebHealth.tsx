import { useCallback, useEffect, useMemo, useState } from 'react';
import { type AppError, formatBytes } from '../api';
import { Empty, ErrorBox, Spinner, useTauriEvent, useToast } from '../components/ui';
import { LineChart } from '../components/LineChart';
import { type Alert, DIAG_LABEL, type Diagnosis, type HistoryResult, type MonitorConfig, fmtClock, fmtTime, pct, webApi } from './api';

export function DiagnosisView({ monitor, running }: { monitor: MonitorConfig; running: boolean }) {
  const [d, setD] = useState<Diagnosis>();
  const [error, setError] = useState<AppError>();
  const load = useCallback(() => { webApi.diagnose(monitor.id).then(x => { setD(x); setError(undefined); }).catch(e => setError(e as AppError)); }, [monitor.id]);
  useEffect(() => { if (running) { load(); const t = setInterval(load, 15000); return () => clearInterval(t); } }, [load, running]);
  if (!running) return <Empty title="Monitoring is stopped">Diagnosis correlates live signals (service, probes, workers, TCP, request and error rates, system pressure, error-log evidence). Start monitoring to diagnose.</Empty>;
  return (
    <div className="panel" data-testid="diagnosis">
      <ErrorBox error={error} />
      {!d ? <Spinner label="Diagnosing" /> : (
        <>
          <div className={`wm-verdict ${d.findings.some(f => f.severity === 'critical') ? 'crit' : d.findings.some(f => f.severity === 'warning') ? 'warn' : 'ok'}`}>
            <span className="badge">{DIAG_LABEL[d.state] ?? d.state}</span> <strong>{d.headline}</strong>
            <small className="muted"> · generated {fmtClock(d.generatedAt)} · <button className="linklike" onClick={load}>refresh</button></small>
          </div>
          <h3>Signals</h3>
          <dl className="wm-facts">{d.signals.flatMap(([k, v]) => [<dt key={`k${k}`}>{k}</dt>, <dd key={`v${k}`}>{v}</dd>])}</dl>
          <h3>Findings</h3>
          {d.findings.length === 0 ? <p className="muted">No findings.</p> : d.findings.map(f => (
            <div key={f.code + f.title} className={`wm-finding ${f.severity}`}>
              <div><strong>{f.title}</strong> <span className="chip">{f.severity}</span> <span className="chip">confidence: {f.confidence}</span></div>
              <ul>{f.evidence.filter(Boolean).map(e => <li key={e}>{e}</li>)}</ul>
            </div>
          ))}
          <h3>Missing signals</h3>
          {d.missingSignals.length === 0 ? <p className="muted">All signals available.</p> : <ul className="wm-missing">{d.missingSignals.map(m => <li key={m}>{m}</li>)}</ul>}
          <p className="hint">Diagnosis is deterministic and evidence-based. A localhost probe success does not prove internet availability; PHP or database are never asserted as the root cause without log evidence. No automatic remediation is performed.</p>
        </>
      )}
    </div>
  );
}

export function AlertsView({ monitor }: { monitor: MonitorConfig }) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [error, setError] = useState<AppError>();
  const toast = useToast();
  const load = useCallback(() => { webApi.alerts(monitor.id).then(a => { setAlerts([...a].reverse()); setError(undefined); }).catch(e => setError(e as AppError)); }, [monitor.id]);
  useEffect(() => { load(); }, [load]);
  useTauriEvent<{ monitorId: string; alertsChanged?: boolean }>('webmon-update', e => { if (e.payload.monitorId === monitor.id && e.payload.alertsChanged) load(); });
  const ack = async (a: Alert) => { try { await webApi.ackAlert(monitor.id, a.id); load(); } catch (e) { toast('error', (e as AppError).message); } };
  const active = alerts.filter(a => !a.resolvedTs);
  return (
    <div className="panel" data-testid="alerts">
      <ErrorBox error={error} />
      <p className="muted small-text">Local, deterministic alerts (consecutive samples: {monitor.thresholds.consecutiveSamples}, cooldown {monitor.thresholds.cooldownSecs}s). Alerts never block IPs, restart services or change anything on the server.</p>
      <h2>Active ({active.length})</h2>
      {active.length === 0 ? <p className="ok">No active alerts.</p> : <AlertTable alerts={active} onAck={ack} />}
      <h2>History</h2>
      {alerts.length === 0 ? <p className="muted">No alerts recorded.</p> : <AlertTable alerts={alerts.filter(a => a.resolvedTs)} onAck={ack} />}
    </div>
  );
}

function AlertTable({ alerts, onAck }: { alerts: Alert[]; onAck: (a: Alert) => void }) {
  return (
    <table className="dt-table"><thead><tr><th>Severity</th><th>Alert</th><th>Message</th><th>First</th><th>Last / resolved</th><th>Ack</th></tr></thead>
      <tbody>{alerts.slice(0, 300).map(a => <tr key={a.id}><td className={a.severity === 'critical' ? 'crit' : 'warn'}>{a.severity}</td><td>{a.title}</td><td className="small-text">{a.message}</td><td className="small-text">{fmtTime(a.firstTs)}</td><td className="small-text">{a.resolvedTs ? `resolved ${fmtTime(a.resolvedTs)}` : `ongoing · ${fmtClock(a.lastTs)}`}</td>
        <td>{a.acknowledged ? <span className="muted">✓ {fmtClock(a.acknowledgedTs)}</span> : <button className="secondary small" onClick={() => onAck(a)}>Acknowledge</button>}</td></tr>)}</tbody></table>
  );
}

const RANGES: { label: string; secs: number }[] = [{ label: 'Last 1 hour', secs: 3600 }, { label: 'Last 6 hours', secs: 21600 }, { label: 'Last 24 hours', secs: 86400 }, { label: 'Last 7 days', secs: 7 * 86400 }];
const toLocal = (t: number) => { const d = new Date(t * 1000); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };

export function HistoryView({ monitor, vhost }: { monitor: MonitorConfig; vhost: string }) {
  const [range, setRange] = useState<number | 'custom'>(3600);
  const [custom, setCustom] = useState({ from: '', to: '' });
  const [h, setH] = useState<HistoryResult>();
  const [usage, setUsage] = useState<{ bytes: number; files: number; oldestDay?: string | null }>();
  const [error, setError] = useState<AppError>();
  const [loading, setLoading] = useState(false);
  const toast = useToast();
  const span = useMemo(() => {
    const now = Math.floor(Date.now() / 1000);
    if (range === 'custom') return { from: custom.from ? Math.floor(new Date(custom.from).getTime() / 1000) : now - 3600, to: custom.to ? Math.floor(new Date(custom.to).getTime() / 1000) : now };
    return { from: now - range, to: now };
  }, [range, custom]);
  const load = useCallback(async () => {
    setLoading(true);
    try { setH(await webApi.history(monitor.id, span.from, span.to, vhost)); setUsage(await webApi.usage(monitor.id)); setError(undefined); } catch (e) { setError(e as AppError); } finally { setLoading(false); }
  }, [monitor.id, span, vhost]);
  useEffect(() => { load(); }, [load]);
  const exportCsv = async () => { try { const p = await webApi.exportCsv(monitor.id, { kind: 'history', from: span.from, to: span.to, vhost }); if (p) toast('success', `Exported to ${p}`); } catch (e) { toast('error', (e as AppError).message); } };
  const s = h?.summary;
  const pts = (f: (p: HistoryResult['summary']['series'][number]) => number | null | undefined) => (s?.series ?? []).map(p => [p.ts + 30, f(p) ?? null] as [number, number | null]);
  const hp = (f: (x: HistoryResult['health'][number]) => number | null | undefined) => (h?.health ?? []).map(x => [x.ts, f(x) ?? null] as [number, number | null]);
  const gapSecs = 150;
  const gapMinutes = (h?.gaps ?? []).reduce((a, g) => a + (g.to - g.from) / 60, 0);
  return (
    <div data-testid="history">
      <div className="row wrap">
        <div className="seg">{RANGES.map(r => <button key={r.secs} className={range === r.secs ? 'selected' : ''} onClick={() => setRange(r.secs)}>{r.label}</button>)}<button className={range === 'custom' ? 'selected' : ''} onClick={() => { setRange('custom'); if (!custom.from) setCustom({ from: toLocal(span.from), to: toLocal(span.to) }); }}>Custom</button></div>
        {range === 'custom' && <><label className="muted">From <input type="datetime-local" value={custom.from} onChange={e => setCustom({ ...custom, from: e.target.value })} /></label><label className="muted">To <input type="datetime-local" value={custom.to} onChange={e => setCustom({ ...custom, to: e.target.value })} /></label></>}
        <button className="secondary" onClick={load} disabled={loading}>{loading ? <Spinner label="Loading" /> : 'Reload'}</button>
        <button className="secondary" onClick={exportCsv} disabled={!h}>Export per-minute CSV</button>
      </div>
      <ErrorBox error={error} />
      {h && (
        <>
          <p className="muted small-text">Historical aggregates (saved per minute, redacted; raw lines are never stored). {h.minutesRecorded} recorded minute(s){h.first ? ` from ${fmtTime(h.first)} to ${fmtTime(h.last)}` : ''}. <strong>{h.gaps.length} gap(s), {gapMinutes.toFixed(0)} min without data</strong> — gaps are periods when monitoring was not running and are shown as breaks, never as zero traffic. Retention {monitor.retention.days} day(s), quota {monitor.retention.maxMb} MB; using {usage ? formatBytes(usage.bytes) : '…'}{usage?.oldestDay ? ` since ${usage.oldestDay}` : ''}.</p>
          {s && <div className="cards">
            <div className="card"><span>Requests</span><strong>{s.requests.toLocaleString()}</strong><small>{s.minutesWithData} minute(s) with traffic</small></div>
            <div className="card"><span>5xx rate</span><strong>{pct(s.errorRate)}</strong><small>4xx {pct(s.clientErrorRate)}</small></div>
            <div className="card"><span>Peak req/s</span><strong>{s.peakRps}</strong><small>highest single second</small></div>
            <div className="card"><span>Error-log lines</span><strong>{s.errorLines.toLocaleString()}</strong><small>{s.errorCategories.slice(0, 3).map(([c, n]) => `${c} ${n}`).join(' · ') || '—'}</small></div>
          </div>}
          <h2>Incident timeline</h2>
          <div className="charts">
            <LineChart title="Requests per minute" from={span.from} to={span.to} gapSecs={gapSecs} format={v => v.toFixed(0)} series={[{ name: 'requests', color: 'var(--chart-1)', points: pts(p => p.requests) }, { name: '5xx', color: 'var(--chart-5)', points: pts(p => p.s5) }, { name: '4xx', color: 'var(--chart-4)', points: pts(p => p.s4) }]} />
            <LineChart title="Error-log lines per minute" from={span.from} to={span.to} gapSecs={gapSecs} format={v => v.toFixed(0)} series={[{ name: 'error lines', color: 'var(--chart-5)', points: pts(p => p.errorLines) }]} />
            <LineChart title="Workers & TCP (health samples)" from={span.from} to={span.to} gapSecs={Math.max(monitor.limits.healthIntervalSecs * 3, 120)} format={v => v.toFixed(0)} series={[{ name: 'busy workers', color: 'var(--chart-3)', points: hp(x => x.status?.busyWorkers) }, { name: 'TCP', color: 'var(--chart-6)', points: hp(x => x.tcp?.total) }]} />
            <LineChart title="System CPU % / memory %" from={span.from} to={span.to} yMax={100} gapSecs={Math.max(monitor.limits.healthIntervalSecs * 3, 120)} format={v => `${v.toFixed(0)}%`} series={[{ name: 'CPU', color: 'var(--chart-2)', points: hp(x => x.system?.cpuPercent) }, { name: 'memory', color: 'var(--chart-4)', points: hp(x => x.system?.memUsedPercent) }]} />
          </div>
          <div className="grid2 top">
            <div className="panel"><h2>Monitoring gaps</h2>{h.gaps.length === 0 ? <p className="muted">No gaps in this range.</p> : <ul className="wm-events">{h.gaps.slice(0, 50).map(g => <li key={g.from}>{fmtTime(g.from)} – {fmtClock(g.to)} ({((g.to - g.from) / 60).toFixed(0)} min)</li>)}</ul>}</div>
            <div className="panel"><h2>Alerts & events</h2><ul className="wm-events">
              {h.alerts.slice(-20).map(a => <li key={a.id}><span className={a.severity === 'critical' ? 'crit' : 'warn'}>●</span> {fmtTime(a.firstTs)} <strong>{a.title}</strong> — {a.message}</li>)}
              {h.events.slice(-30).map((e, i) => <li key={i}><span className="muted">{fmtTime(e.ts)}</span> {e.kind.replace(/_/g, ' ')}{e.source ? ` · ${e.source}` : ''} — {e.detail}</li>)}
            </ul></div>
            <div className="panel"><h2>Top IPs (from saved per-minute top lists)</h2>
              <table className="dt-table"><tbody>{s?.topIps.slice(0, 15).map(ip => <tr key={ip.ip}><td className="mono">{ip.ip}</td><td className="num">{ip.requests.toLocaleString()}</td><td className="num">{pct(ip.share)}</td></tr>)}</tbody></table>
              {s?.listsTruncated && <p className="muted small-text">Saved minutes keep the top 200 IPs/URLs; totals for smaller addresses are lower bounds.</p>}
            </div>
            <div className="panel"><h2>Top error URLs</h2>
              <table className="dt-table"><tbody>{s?.topErrorPaths.slice(0, 15).map(p => <tr key={p.path}><td className="mono ellipsis" title={p.path}>{p.path}</td><td className="num crit">{p.e5}</td><td className="num warn">{p.e4}</td></tr>)}</tbody></table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
