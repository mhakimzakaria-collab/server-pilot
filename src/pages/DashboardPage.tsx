import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, formatBytes, formatDate, formatUptime, type AppError, type Dashboard, type MetricHistory, type MetricSample } from '../api';
import { Empty, ErrorBox, Spinner, useTauriEvent, useToast } from '../components/ui';
import { ExportMenu, Skeleton } from '../components/DataTable';
import { LineChart } from '../components/LineChart';
import { useSessions } from '../state';
import { aiContext } from '../aiContext';
import { buildHealthReport, healthWarnings, reportBase64 } from '../reports/healthReport';

type WindowKey = '15m' | '1h' | '6h' | '24h' | 'custom';
const WINDOWS: Record<Exclude<WindowKey, 'custom'>, number> = { '15m': 900, '1h': 3600, '6h': 21600, '24h': 86400 };
const COLORS = { cpu: 'var(--chart-1)', mem: 'var(--chart-2)', swap: 'var(--chart-3)', load1: 'var(--chart-4)', load15: 'var(--chart-5)', rx: 'var(--chart-2)', tx: 'var(--chart-1)', disk: 'var(--chart-6)' };

function Meter({ label, percent, detail }: { label: string; percent: number | null | undefined; detail: string }) {
  const p = percent == null ? null : Math.max(0, Math.min(100, percent));
  const tone = p == null ? '' : p >= 90 ? 'crit' : p >= 75 ? 'warn' : 'ok';
  return (
    <div className="card">
      <span>{label}</span>
      <strong>{p == null ? '—' : `${p.toFixed(1)}%`}</strong>
      <div className={`meter ${tone}`}><div style={{ width: `${p ?? 0}%` }} /></div>
      <small>{detail}</small>
    </div>
  );
}

const toLocalInput = (t: number) => { const d = new Date(t * 1000); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };

export function DashboardPage() {
  const { active, activeProfile } = useSessions();
  const toast = useToast();
  const [data, setData] = useState<Dashboard>();
  const [error, setError] = useState<AppError>();
  const [loading, setLoading] = useState(false);
  const [lastOk, setLastOk] = useState<number>();
  const [interval, setIntervalSecs] = useState(15);
  const [monitoring, setMonitoring] = useState(true);
  const [win, setWin] = useState<WindowKey>('15m');
  const [custom, setCustom] = useState<{ from: string; to: string }>({ from: '', to: '' });
  const [history, setHistory] = useState<MetricHistory>();
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  const [exporting, setExporting] = useState(false);
  const sessionId = active?.sessionId;
  const sessionRef = useRef(sessionId);
  sessionRef.current = sessionId;

  const range = useMemo(() => {
    if (win === 'custom') {
      const from = custom.from ? Math.floor(new Date(custom.from).getTime() / 1000) : now - 3600;
      const to = custom.to ? Math.floor(new Date(custom.to).getTime() / 1000) : now;
      return { from, to };
    }
    return { from: now - WINDOWS[win], to: now };
  }, [win, custom, now]);

  const loadHistory = useCallback(async () => {
    if (!sessionId) return;
    try { setHistory(await api.metricsHistory(sessionId, range.from, range.to, 600)); } catch { /* shown via snapshot errors */ }
  }, [sessionId, range]);

  // Background sampler while the page is open (or until disabled). Samples arrive as events.
  useEffect(() => {
    if (!sessionId) return;
    setData(undefined); setError(undefined); setLastOk(undefined);
    if (!monitoring) { api.metricsStop(sessionId).catch(() => {}); return; }
    setLoading(true);
    api.metricsStart(sessionId, interval).catch(e => setError(e as AppError));
    return () => { api.metricsStop(sessionId).catch(() => {}); };
  }, [sessionId, monitoring, interval]);

  useTauriEvent<{ sessionId: string; sample: MetricSample; dashboard: Dashboard }>('metrics-sample', e => {
    if (e.payload.sessionId !== sessionRef.current) return;
    setData(e.payload.dashboard); setError(undefined); setLoading(false); setLastOk(e.payload.sample.ts);
    setNow(Math.floor(Date.now() / 1000));
  });
  useTauriEvent<{ sessionId: string; error: AppError }>('metrics-error', e => {
    if (e.payload.sessionId === sessionRef.current) { setError(e.payload.error); setLoading(false); }
  });
  useEffect(() => { loadHistory(); }, [loadHistory, lastOk]);
  useEffect(() => { if (win !== 'custom') { const t = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 30000); return () => clearInterval(t); } }, [win]);

  const refresh = async () => {
    if (!sessionId) return;
    setLoading(true);
    try { const r = await api.dashboard(sessionId); setData(r.dashboard); setLastOk(r.sample.ts); setError(undefined); setNow(Math.floor(Date.now() / 1000)); }
    catch (e) { setError(e as AppError); } finally { setLoading(false); }
  };

  const exportSnapshot = async () => { if (sessionId) try { const p = await api.exportSnapshotCsv(sessionId); if (p) toast('success', `Snapshot exported to ${p}`); } catch (e) { toast('error', (e as AppError).message); } };
  const exportHistory = async () => { if (sessionId) try { const p = await api.exportHistoryCsv(sessionId, range.from, range.to); if (p) toast('success', `History exported to ${p}`); } catch (e) { toast('error', (e as AppError).message); } };
  const exportPdf = async () => {
    if (!sessionId || !data || !active) return;
    setExporting(true);
    try {
      const full = await api.metricsHistory(sessionId, range.from, range.to, 400);
      const doc = buildHealthReport({ dashboard: data, connection: `${active.username}@${active.host}:${active.port}`, environment: activeProfile?.environment ?? 'unknown',
        samples: full.samples, windowFrom: range.from, windowTo: range.to, historyFirst: full.first, historyLast: full.last });
      const p = await api.saveExport(`health-report-${data.hostname}-${new Date().toISOString().slice(0, 10)}.pdf`, 'pdf', { base64: reportBase64(doc) });
      if (p) toast('success', `PDF report saved to ${p}`);
    } catch (e) { toast('error', (e as AppError).message ?? String(e)); } finally { setExporting(false); }
  };

  if (!active) return <section className="page"><Empty title="No server connected">Metrics appear only for a verified, authenticated SSH session. Nothing here is simulated.</Empty></section>;
  const memPct = data && data.memTotalKb ? (data.memUsedKb / data.memTotalKb) * 100 : null;
  const root = data?.disks.find(d => d.mount === '/') ?? data?.disks[0];
  const s = history?.samples ?? [];
  const pts = (f: (m: MetricSample) => number | null | undefined) => s.map(m => [m.ts, f(m) ?? null] as [number, number | null]);
  const gap = Math.max(interval * 3, 90);
  const warnings = data ? healthWarnings(data) : [];
  const pct = (v: number) => `${v.toFixed(0)}%`;
  return (
    <section className="page">
      <div className="page-head">
        <div><h1>{data?.hostname || active.host}</h1><p className="sub">{data ? `${data.os} · kernel ${data.kernel} · ${data.arch}` : 'Collecting live metrics over SSH…'}</p></div>
        <div className="row wrap">
          <label className="check"><input type="checkbox" checked={monitoring} onChange={e => setMonitoring(e.target.checked)} /> Monitoring</label>
          <label className="muted">every <select value={interval} onChange={e => setIntervalSecs(Number(e.target.value))} aria-label="Refresh interval">{[5, 15, 30, 60, 300].map(n => <option key={n} value={n}>{n < 60 ? `${n}s` : `${n / 60}m`}</option>)}</select></label>
          <button className="secondary" onClick={refresh} disabled={loading}>{loading ? <Spinner label="Refreshing" /> : 'Refresh now'}</button>
          <ExportMenu disabled={!data || exporting} label={exporting ? 'Exporting…' : 'Export'} items={[
            { label: 'Snapshot (CSV)', onClick: exportSnapshot },
            { label: 'History samples in window (CSV)', onClick: exportHistory, disabled: !history?.rawInWindow },
            { label: 'Health report (PDF)', onClick: exportPdf },
          ]} />
          {data && <button className="secondary" onClick={() => aiContext.add('metrics', `server metrics (${data.hostname})`, `OS: ${data.os}\nKernel: ${data.kernel}\nUptime(s): ${data.uptimeSeconds}\nLoad: ${data.loadAverage.join(' ')}\nCPU%: ${data.cpuPercent}\nMem used/total KiB: ${data.memUsedKb}/${data.memTotalKb}\nSwap used/total KiB: ${data.swapUsedKb}/${data.swapTotalKb}\nDisks: ${data.disks.map(x => `${x.mount} ${x.percent}%`).join(', ')}`)}>Attach to AI</button>}
        </div>
      </div>
      <p className="muted status-line">{lastOk ? `Last successful sample ${formatDate(lastOk)}` : 'Waiting for first sample…'}{monitoring ? ` · sampling every ${interval < 60 ? `${interval}s` : `${interval / 60}m`} while this page is open` : ' · monitoring paused (no history recorded)'}{error ? ' · last attempt failed' : ''}</p>
      <ErrorBox error={error} />
      {activeProfile?.environment === 'production' && <div className="banner prod">PRODUCTION server — modifying actions require typed confirmation.</div>}
      {!data && !error && <Skeleton rows={5} />}
      {data && (
        <>
          {warnings.length > 0 && <div className="banner warnbox">{warnings.map(w => <span key={w.text} className={w.level === 'critical' ? 'crit' : 'warn'}>⚠ {w.text}</span>)}</div>}
          <div className="cards">
            <Meter label="CPU" percent={data.cpuPercent} detail={`${data.cpuCount} core(s) · load ${data.loadAverage.map(l => l.toFixed(2)).join(' / ')}`} />
            <Meter label="Memory" percent={memPct} detail={`${formatBytes(data.memUsedKb * 1024)} used of ${formatBytes(data.memTotalKb * 1024)}${data.swapTotalKb ? ` · swap ${formatBytes(data.swapUsedKb * 1024)}/${formatBytes(data.swapTotalKb * 1024)}` : ''}`} />
            <Meter label={`Disk ${root?.mount ?? ''}`} percent={root?.percent} detail={root ? `${formatBytes(root.usedKb * 1024)} used of ${formatBytes(root.totalKb * 1024)}` : 'No filesystems reported'} />
            <div className="card"><span>Uptime</span><strong>{formatUptime(data.uptimeSeconds)}</strong><small>{data.processTotal} processes · {data.processRunning} running{data.processZombie ? ` · ${data.processZombie} zombie` : ''}</small></div>
          </div>

          <div className="panel">
            <div className="row wrap">
              <h2 style={{ margin: 0 }}>History</h2>
              <div className="seg">{(['15m', '1h', '6h', '24h', 'custom'] as WindowKey[]).map(k => <button key={k} className={win === k ? 'selected' : ''} onClick={() => { setWin(k); if (k === 'custom' && !custom.from && history?.first) setCustom({ from: toLocalInput(history.first), to: toLocalInput(now) }); }}>{k === 'custom' ? 'Custom' : `Last ${k}`}</button>)}</div>
              {win === 'custom' && <>
                <label className="muted">From <input type="datetime-local" value={custom.from} onChange={e => setCustom({ ...custom, from: e.target.value })} /></label>
                <label className="muted">To <input type="datetime-local" value={custom.to} onChange={e => setCustom({ ...custom, to: e.target.value })} /></label>
              </>}
              <span className="muted">{history?.total ? `Recorded history: ${formatDate(history.first)} – ${formatDate(history.last)} · ${history.total.toLocaleString()} samples · ${history.rawInWindow} in window` : 'No history recorded yet — samples are stored only while monitoring runs.'}</span>
            </div>
            <div className="charts">
              <LineChart title="CPU utilization" from={range.from} to={range.to} gapSecs={gap} yMax={100} format={pct} series={[{ name: 'CPU %', color: COLORS.cpu, points: pts(m => m.cpuPercent) }]} />
              <LineChart title="Memory & swap" from={range.from} to={range.to} gapSecs={gap} yMax={100} format={pct} series={[{ name: 'Memory %', color: COLORS.mem, points: pts(m => m.memPercent) }, ...(data.swapTotalKb ? [{ name: 'Swap %', color: COLORS.swap, points: pts(m => m.swapPercent) }] : [])]} />
              <LineChart title="Load average" from={range.from} to={range.to} gapSecs={gap} format={v => v.toFixed(2)} series={[{ name: 'load1', color: COLORS.load1, points: pts(m => m.load1) }, { name: 'load15', color: COLORS.load15, points: pts(m => m.load15) }]} />
              <LineChart title="Network throughput (from counter deltas)" from={range.from} to={range.to} gapSecs={gap} format={v => `${formatBytes(v)}/s`} series={[{ name: 'RX', color: COLORS.rx, points: pts(m => m.rxBps) }, { name: 'TX', color: COLORS.tx, points: pts(m => m.txBps) }]} />
              <LineChart title="Disk utilization" from={range.from} to={range.to} gapSecs={gap} yMax={100} format={pct} series={[{ name: '/ %', color: COLORS.cpu, points: pts(m => m.rootDiskPercent) }, { name: 'fullest FS %', color: COLORS.disk, points: pts(m => m.maxDiskPercent) }]} />
            </div>
          </div>

          <div className="grid2 top">
            <div className="panel">
              <h2>Filesystems</h2>
              <table><thead><tr><th>Mount</th><th>Device</th><th className="num">Used</th><th className="num">Size</th><th className="num">Use%</th></tr></thead>
                <tbody>{data.disks.map(d => <tr key={d.mount + d.filesystem}><td>{d.mount}</td><td className="mono">{d.filesystem}</td><td className="num">{formatBytes(d.usedKb * 1024)}</td><td className="num">{formatBytes(d.totalKb * 1024)}</td><td className={`num ${d.percent >= 90 ? 'crit' : d.percent >= 75 ? 'warn' : ''}`}>{d.percent}%</td></tr>)}</tbody>
              </table>
            </div>
            <div className="panel">
              <h2>Network</h2>
              <table><thead><tr><th>Interface</th><th>Addresses</th><th className="num">RX total</th><th className="num">TX total</th></tr></thead>
                <tbody>{data.interfaces.map(i => <tr key={i.name}><td>{i.name}</td><td className="mono">{i.addresses.join(', ') || '—'}</td><td className="num">{formatBytes(i.rxBytes)}</td><td className="num">{formatBytes(i.txBytes)}</td></tr>)}</tbody>
              </table>
            </div>
          </div>
          <div className="panel">
            <h2>Top processes by CPU</h2>
            {data.topProcesses.length === 0 ? <p className="muted">The server's <code>ps</code> does not support sorted output (e.g. BusyBox).</p> : (
              <table><thead><tr><th>PID</th><th>User</th><th className="num">CPU%</th><th className="num">MEM%</th><th>Command</th></tr></thead>
                <tbody>{data.topProcesses.map(p => <tr key={p.pid}><td>{p.pid}</td><td>{p.user}</td><td className="num">{p.cpu}</td><td className="num">{p.mem}</td><td className="mono">{p.command}</td></tr>)}</tbody>
              </table>
            )}
          </div>
          <p className="muted">Snapshot collected {formatDate(data.collectedAt)} from /proc over SSH (agentless). Times shown in {Intl.DateTimeFormat().resolvedOptions().timeZone}; CSV exports use UTC.</p>
        </>
      )}
    </section>
  );
}
