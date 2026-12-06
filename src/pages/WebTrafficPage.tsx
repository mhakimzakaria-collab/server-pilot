import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { type AppError, formatBytes } from '../api';
import { Empty, ErrorBox, Spinner, useConfirm, useTauriEvent, useToast } from '../components/ui';
import { ExportMenu, Skeleton } from '../components/DataTable';
import { LineChart } from '../components/LineChart';
import { useSessions } from '../state';
import { MonitorWizard } from '../webmon/MonitorWizard';
import { type LiveView, type MonitorConfig, type RecordFilter, SOURCE_LABEL, STATE_LABEL, fmtClock, fmtTime, pct, webApi } from '../webmon/api';
import { IpExplorer, RequestsView } from '../webmon/WebInvestigate';
import { AlertsView, DiagnosisView, HistoryView } from '../webmon/WebHealth';
import { buildWebReport, webReportBase64 } from '../webmon/webReport';

type Tab = 'Overview' | 'IP Explorer' | 'Requests' | 'Diagnosis' | 'Alerts' | 'History' | 'Sources';
const TABS: Tab[] = ['Overview', 'IP Explorer', 'Requests', 'Diagnosis', 'Alerts', 'History', 'Sources'];
const WINDOWS: { secs: number; label: string }[] = [{ secs: 60, label: 'Last 1 min' }, { secs: 300, label: 'Last 5 min' }, { secs: 900, label: 'Last 15 min' }, { secs: 3600, label: 'Last 1 hour' }];
export const OPEN_WIZARD_EVENT = 'sp-open-webmon-wizard';

function Stat({ label, value, detail, tone, testId }: { label: string; value: string; detail?: string; tone?: string; testId?: string }) {
  return <div className="card" data-testid={testId}><span>{label}</span><strong className={tone}>{value}</strong>{detail && <small>{detail}</small>}</div>;
}

function StatusBar({ status }: { status: number[] }) {
  const total = status.reduce((a, b) => a + b, 0);
  if (!total) return <p className="muted">No requests in this window.</p>;
  const parts = [{ k: '2xx', v: status[2], c: 'var(--ok)' }, { k: '3xx', v: status[3], c: 'var(--chart-1)' }, { k: '4xx', v: status[4], c: 'var(--warn)' }, { k: '5xx', v: status[5], c: 'var(--crit)' }, { k: 'other', v: status[0] + status[1], c: 'var(--muted)' }].filter(p => p.v > 0);
  return (
    <div>
      <div className="wm-statusbar" role="img" aria-label={parts.map(p => `${p.k} ${p.v}`).join(', ')}>{parts.map(p => <span key={p.k} style={{ width: `${(p.v / total) * 100}%`, background: p.c }} />)}</div>
      <div className="legend">{parts.map(p => <span key={p.k}><i style={{ background: p.c }} />{p.k} {p.v.toLocaleString()} ({((p.v / total) * 100).toFixed(1)}%)</span>)}</div>
    </div>
  );
}

export function WebTrafficPage() {
  const { active, activeProfile, profiles, sessions } = useSessions();
  const toast = useToast();
  const confirm = useConfirm();
  const [configs, setConfigs] = useState<MonitorConfig[]>([]);
  const [selectedId, setSelectedId] = useState<string>();
  const [wizard, setWizard] = useState<{ profileId: string; existing?: MonitorConfig }>();
  const [tab, setTab] = useState<Tab>('Overview');
  const [win, setWin] = useState(300);
  const [vhost, setVhost] = useState('');
  const [live, setLive] = useState<LiveView>();
  const [liveErr, setLiveErr] = useState<AppError>();
  const [busy, setBusy] = useState(false);
  const [ipFocus, setIpFocus] = useState<string>();
  const [requestFilter, setRequestFilter] = useState<RecordFilter>({});
  const [loaded, setLoaded] = useState(false);
  const profileId = activeProfile?.id;
  const selected = configs.find(c => c.id === selectedId);
  const session = selected ? sessions.find(s => s.profileId === selected.profileId) : active;
  const selRef = useRef(selectedId);
  selRef.current = selectedId;

  const reload = useCallback(async () => {
    try {
      const all = await webApi.configs();
      setConfigs(all);
      setLoaded(true);
      setSelectedId(id => (id && all.some(c => c.id === id) ? id : all.find(c => c.profileId === profileId)?.id ?? all[0]?.id));
    } catch (e) { toast('error', (e as AppError).message); }
  }, [profileId, toast]);
  useEffect(() => { reload(); }, [reload]);
  useEffect(() => { if (profileId) setSelectedId(id => { const cur = configs.find(c => c.id === id); return cur && cur.profileId === profileId ? id : configs.find(c => c.profileId === profileId)?.id ?? id; }); }, [profileId, configs]);
  useEffect(() => {
    const open = (e: Event) => { const pid = (e as CustomEvent).detail?.profileId; if (pid) setWizard({ profileId: pid }); };
    window.addEventListener(OPEN_WIZARD_EVENT, open);
    return () => window.removeEventListener(OPEN_WIZARD_EVENT, open);
  }, []);

  const fetchLive = useCallback(async () => {
    const id = selRef.current;
    if (!id) return;
    try { const v = await webApi.live(id, win, vhost); if (selRef.current === id) { setLive(v); setLiveErr(undefined); } }
    catch (e) { if (selRef.current === id) { setLive(undefined); setLiveErr(e as AppError); } }
  }, [win, vhost]);
  useEffect(() => { setLive(undefined); setLiveErr(undefined); fetchLive(); const t = setInterval(fetchLive, 5000); return () => clearInterval(t); }, [fetchLive, selectedId]);
  const lastEvent = useRef(0);
  useTauriEvent<{ monitorId: string }>('webmon-update', e => {
    if (e.payload.monitorId !== selRef.current) return;
    const now = Date.now();
    if (now - lastEvent.current < 1000) return;
    lastEvent.current = now;
    fetchLive();
  });

  const start = async () => {
    if (!selected) return;
    setBusy(true);
    try { await webApi.start(selected.id); toast('success', `Monitoring started: ${selected.name}`); await fetchLive(); }
    catch (e) { toast('error', (e as AppError).message); } finally { setBusy(false); }
  };
  const stop = async () => {
    if (!selected) return;
    setBusy(true);
    try { await webApi.stop(selected.id); toast('info', 'Monitoring stopped.'); setLive(undefined); await fetchLive(); }
    catch (e) { toast('error', (e as AppError).message); } finally { setBusy(false); }
  };
  const remove = async () => {
    if (!selected) return;
    if (!(await confirm({ title: `Delete monitor ${selected.name}?`, body: 'The configuration is removed. Local monitoring history for it is deleted as well. Nothing on the server is touched.', danger: true }))) return;
    try { await webApi.deleteConfig(selected.id, true); setSelectedId(undefined); await reload(); } catch (e) { toast('error', (e as AppError).message); }
  };
  const exportCsv = async (kind: 'requests' | 'ips' | 'alerts') => {
    if (!selected) return;
    try { const p = await webApi.exportCsv(selected.id, { kind, filter: kind === 'requests' ? requestFilter : {} }); if (p) toast('success', `Exported to ${p}`); } catch (e) { toast('error', (e as AppError).message); }
  };
  const exportPdf = async () => {
    if (!selected || !live) return;
    try {
      const prof = profiles.find(p => p.id === selected.profileId);
      const diag = await webApi.diagnose(selected.id).catch(() => undefined);
      const hist = await webApi.history(selected.id, live.serverNow - Math.max(win, 3600), live.serverNow, vhost).catch(() => undefined);
      const ip = ipFocus ? await webApi.ipDetail(selected.id, ipFocus, {}).catch(() => undefined) : undefined;
      const doc = buildWebReport({
        server: prof ? `${prof.username}@${prof.host}:${prof.port}` : selected.profileId, environment: prof?.environment ?? 'unknown', monitor: selected.name,
        vhost: vhost ? selected.vhosts.find(v => v.id === vhost)?.name ?? vhost : 'All virtual hosts', windowLabel: WINDOWS.find(w => w.secs === win)?.label ?? `${win}s`,
        summary: live.summary, status: live.status, diagnosis: diag, gaps: hist?.gaps ?? [], historySummary: hist?.summary, alerts: live.alerts, ip: ip && ipFocus ? { ip: ipFocus, detail: ip } : undefined,
        sources: live.status.sources, health: live.health,
      });
      const p = await (await import('../api')).api.saveExport(`web-incident-report-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-')}.pdf`, 'pdf', { base64: webReportBase64(doc) });
      if (p) toast('success', `Incident report saved to ${p}`);
    } catch (e) { toast('error', (e as AppError).message ?? String(e)); }
  };

  const status = live?.status;
  const running = !!status && status.state !== 'stopped';
  const notRunning = liveErr?.code === 'not_running';
  const s = live?.summary;
  const h = status?.health;
  const freshness = useMemo(() => {
    if (!status) return '';
    const age = status.lastCycleAt ? Math.max(0, Math.floor(Date.now() / 1000) - status.lastCycleAt) : null;
    return `${status.stale ? 'STALE — ' : ''}last read ${age == null ? 'never' : `${age}s ago`} · data through ${fmtClock(status.dataThrough)}`;
  }, [status]);

  if (!loaded) return <section className="page"><Skeleton rows={4} /></section>;
  if (!configs.length && !wizard) {
    return (
      <section className="page">
        <Empty title="No web monitor configured">
          <p>Web Traffic monitors Apache/Nginx access and error logs, worker status and HTTP health over the existing SSH connection — read-only, no server agent.</p>
          {activeProfile ? <button onClick={() => setWizard({ profileId: activeProfile.id })}>Configure web monitor for {activeProfile.name}</button> : <p className="muted">Connect to a server to configure monitoring.</p>}
        </Empty>
      </section>
    );
  }

  const chartFrom = live ? live.serverNow - Math.max(win, 900) : 0;
  const chartTo = live?.serverNow ?? 0;
  const pts = (f: (p: LiveView['summary']['series'][number]) => number | null | undefined) => (s?.series ?? []).map(p => [p.ts + 30, f(p) ?? null] as [number, number | null]);
  const workers = h?.status;

  return (
    <section className="page wm-page">
      <div className="page-head">
        <div>
          <h1>Web Traffic</h1>
          <p className="sub">Live access-log, worker and HTTP health monitoring over SSH (read-only).</p>
        </div>
        <div className="row wrap">
          <label className="muted">Monitor <select aria-label="Monitor" value={selectedId ?? ''} onChange={e => { setSelectedId(e.target.value); setIpFocus(undefined); setVhost(''); }}>
            {configs.map(c => <option key={c.id} value={c.id}>{c.name} — {profiles.find(p => p.id === c.profileId)?.name ?? 'unknown server'}</option>)}
          </select></label>
          <button className="secondary" onClick={() => setWizard({ profileId: activeProfile?.id ?? selected?.profileId ?? profiles[0]?.id })} disabled={!profiles.length}>+ New monitor</button>
          {selected && <button className="secondary" onClick={() => setWizard({ profileId: selected.profileId, existing: selected })} disabled={running}>Edit</button>}
          {selected && <button className="secondary" onClick={remove} disabled={running}>Delete</button>}
          {selected && (running ? <button className="secondary" onClick={stop} disabled={busy}>Stop monitoring</button> : <button onClick={start} disabled={busy || !session}>{session ? 'Start monitoring' : 'Connect to start'}</button>)}
        </div>
      </div>
      {selected && (
        <p className={`status-line ${status?.stale ? 'warn' : 'muted'}`} data-testid="wm-state">
          <span className={`mode-badge ${running && !status?.stale ? 'rw' : 'ro'}`}>{status ? STATE_LABEL[status.state] ?? status.state : notRunning ? 'Not running' : '…'}</span>{' '}
          {status && freshness}{status && ` · ${status.recordsTotal.toLocaleString()} records ingested · cycle ${status.cycleMs} ms`}
          {notRunning && ' Monitoring is not running for this configuration. Live metrics appear only while it runs; history remains available.'}
        </p>
      )}
      {liveErr && !notRunning && <ErrorBox error={liveErr} />}
      {status && !status.sshConnected && <div className="banner warnbox">⚠ SSH session is not connected. Collection is paused; it resumes from the stored log offsets when you reconnect. Numbers below are not current.</div>}
      {status && status.sources.some(x => x.status === 'permission_denied') && <div className="banner warnbox">⚠ Some log files are not readable by the SSH user (permission denied) — these are NOT empty logs. See Sources.</div>}

      <div className="row wrap wm-toolbar">
        <div className="tabbar" role="tablist">{TABS.map(t => <button key={t} role="tab" aria-selected={tab === t} className={`tab ${tab === t ? 'selected' : ''}`} onClick={() => setTab(t)}>{t}{t === 'Alerts' && status?.activeAlerts ? ` (${status.activeAlerts})` : ''}</button>)}</div>
        <span className="spacer" />
        {['Overview', 'IP Explorer', 'Requests'].includes(tab) && <div className="seg">{WINDOWS.map(w => <button key={w.secs} className={win === w.secs ? 'selected' : ''} onClick={() => setWin(w.secs)}>{w.label}</button>)}</div>}
        {selected && selected.vhosts.length > 1 && <select aria-label="Virtual host" value={vhost} onChange={e => setVhost(e.target.value)}><option value="">All virtual hosts</option>{selected.vhosts.map(v => <option key={v.id} value={v.id}>{v.name}</option>)}</select>}
        <ExportMenu disabled={!selected} items={[
          { label: 'Filtered requests (CSV)', onClick: () => exportCsv('requests'), disabled: !running },
          { label: 'IP investigation (CSV)', onClick: () => exportCsv('ips'), disabled: !running },
          { label: 'Alerts (CSV)', onClick: () => exportCsv('alerts') },
          { label: 'Incident report (PDF)', onClick: exportPdf, disabled: !live },
        ]} />
      </div>

      {selected && tab === 'Overview' && (
        !live ? (notRunning ? <Empty title="Monitoring is stopped">Start monitoring to collect live data. Past data is under History.</Empty> : <Skeleton rows={5} />) : (
          <>
            <p className="muted small-text">Live window: {WINDOWS.find(w => w.secs === win)?.label} by log timestamp (server time). Requests are counted from <strong>primary</strong> sources only{s && s.supplementary ? ` · ${s.supplementary.toLocaleString()} supplementary lines excluded` : ''}{s && s.duplicates ? ` · ${s.duplicates} cross-source duplicates suppressed` : ''}.</p>
            <div className="cards">
              <Stat testId="wm-rps" label="Requests / second" value={s ? s.rps.toFixed(2) : '—'} detail={s ? `peak ${s.peakRps}/s in a single second` : undefined} />
              <Stat label="Requests / minute" value={s ? s.rpm.toFixed(0) : '—'} detail={s ? `${s.requests.toLocaleString()} requests in window` : undefined} />
              <Stat testId="wm-error-rate" label="5xx error rate" value={pct(s?.errorRate)} tone={s?.errorRate != null && s.errorRate >= (selected.thresholds.errorRateWarn) ? 'crit' : ''} detail={s ? `4xx ${pct(s.clientErrorRate)}` : undefined} />
              <Stat label="Unique IPs" value={s ? `${s.uniqueIps.toLocaleString()}${s.uniqueIpsCapped ? '+' : ''}` : '—'} detail={s?.uniqueIpsCapped ? 'per-minute cap reached; lower bound' : 'observed client addresses'} />
              <Stat label="Active TCP connections" value={h?.tcp ? h.tcp.total.toLocaleString() : 'n/a'} detail={h?.tcp ? `ESTABLISHED ${h.tcp.byState.ESTABLISHED ?? 0} · TIME_WAIT ${h.tcp.byState.TIME_WAIT ?? 0} (snapshot ${fmtClock(h.ts)})` : h?.tcpError ?? 'no health sample yet'} />
              <Stat label="Apache workers" value={workers ? `${workers.busyWorkers ?? '?'} busy` : 'n/a'} detail={workers ? `${workers.idleWorkers ?? '?'} idle${workers.utilization != null ? ` · ${pct(workers.utilization, 0)} of ${workers.maxWorkers}` : ' · limit unknown'}` : h?.statusError ?? (selected.status.enabled ? 'no sample yet' : 'mod_status disabled')} />
              <Stat label="Response time" value={s?.duration ? `${s.duration.p95Ms} ms p95` : 'Not available'} detail={s?.duration ? `avg ${s.duration.avgMs.toFixed(0)} ms · max ${s.duration.maxMs.toFixed(0)} ms` : 'log format has no %D / $request_time'} />
              <Stat label="Local HTTP probe" value={h?.probe ? (h.probe.ok ? `OK ${h.probe.httpCode ?? ''}` : h.probe.kind.toUpperCase()) : 'n/a'} tone={h?.probe ? (h.probe.ok ? 'ok' : 'crit') : ''} detail={h?.probe ? `${h.probe.timeMs != null ? `${h.probe.timeMs.toFixed(0)} ms · ` : ''}on the server via SSH (not public reachability)` : 'probe disabled or no sample yet'} />
            </div>
            <div className="panel">
              <h2>Status codes</h2>
              {s && <StatusBar status={s.status} />}
            </div>
            <div className="charts">
              <LineChart title="Requests per minute (by log time)" from={chartFrom} to={chartTo} gapSecs={150} format={v => v.toFixed(0)} series={[{ name: 'requests', color: 'var(--chart-1)', points: pts(p => p.requests) }, { name: '4xx', color: 'var(--chart-4)', points: pts(p => p.s4) }, { name: '5xx', color: 'var(--chart-5)', points: pts(p => p.s5) }]} />
              <LineChart title="Peak requests per second (per minute)" from={chartFrom} to={chartTo} gapSecs={150} format={v => v.toFixed(0)} series={[{ name: 'peak rps', color: 'var(--chart-2)', points: pts(p => p.peakRps) }]} />
              <LineChart title="Apache busy workers & TCP connections (snapshots)" from={chartFrom} to={chartTo} gapSecs={selected.limits.healthIntervalSecs * 3 + 30} format={v => v.toFixed(0)} series={[{ name: 'busy workers', color: 'var(--chart-3)', points: live.health.map(x => [x.ts, x.status?.busyWorkers ?? null] as [number, number | null]) }, { name: 'TCP', color: 'var(--chart-6)', points: live.health.map(x => [x.ts, x.tcp?.total ?? null] as [number, number | null]) }]} />
              <LineChart title="Error-log lines per minute" from={chartFrom} to={chartTo} gapSecs={150} format={v => v.toFixed(0)} series={[{ name: 'error lines', color: 'var(--chart-5)', points: pts(p => p.errorLines) }]} />
            </div>
            <div className="grid2 top">
              <div className="panel">
                <h2>Top IP addresses</h2>
                <table className="dt-table"><thead><tr><th>IP</th><th className="num">Requests</th><th className="num">Share</th><th className="num">4xx</th><th className="num">5xx</th></tr></thead>
                  <tbody>{s?.topIps.slice(0, 12).map(ip => <tr key={ip.ip}><td><button className="linklike mono" onClick={() => { setIpFocus(ip.ip); setTab('IP Explorer'); }}>{ip.ip}</button></td><td className="num">{ip.requests.toLocaleString()}</td><td className="num">{pct(ip.share)}</td><td className="num">{ip.e4}</td><td className="num">{ip.e5}</td></tr>)}</tbody></table>
              </div>
              <div className="panel">
                <h2>Top requested URLs</h2>
                <table className="dt-table"><thead><tr><th>Path</th><th className="num">Requests</th><th className="num">4xx</th><th className="num">5xx</th></tr></thead>
                  <tbody>{s?.topPaths.slice(0, 12).map(p => <tr key={p.path}><td className="mono ellipsis" title={p.path}>{p.path}</td><td className="num">{p.requests.toLocaleString()}</td><td className="num">{p.e4}</td><td className="num">{p.e5}</td></tr>)}</tbody></table>
              </div>
              <div className="panel">
                <h2>Top error-producing URLs</h2>
                {s && s.topErrorPaths.length === 0 ? <p className="muted">No 4xx/5xx in this window.</p> : (
                  <table className="dt-table"><thead><tr><th>Path</th><th className="num">5xx</th><th className="num">4xx</th><th className="num">Total</th></tr></thead>
                    <tbody>{s?.topErrorPaths.slice(0, 12).map(p => <tr key={p.path}><td className="mono ellipsis" title={p.path}><button className="linklike" onClick={() => { setRequestFilter({ path: p.path, status: p.e5 ? '5xx' : '4xx' }); setTab('Requests'); }}>{p.path}</button></td><td className="num crit">{p.e5}</td><td className="num warn">{p.e4}</td><td className="num">{p.requests}</td></tr>)}</tbody></table>
                )}
              </div>
              <div className="panel">
                <h2>User-Agent breakdown</h2>
                <table className="dt-table"><tbody>{s?.uaFamilies.map(([k, v]) => <tr key={k}><td>{k}</td><td className="num">{v.toLocaleString()}</td><td className="num">{pct(v / Math.max(1, s.requests))}</td></tr>)}</tbody></table>
              </div>
            </div>
            <div className="grid2 top">
              <div className="panel">
                <h2>Recent events</h2>
                {live.events.length === 0 ? <p className="muted">No events.</p> : <ul className="wm-events">{live.events.slice(0, 15).map((e, i) => <li key={i}><span className="muted">{fmtClock(e.ts)}</span> <strong>{e.kind.replace(/_/g, ' ')}</strong>{e.source ? ` · ${e.source}` : ''} — {e.detail}</li>)}</ul>}
              </div>
              <div className="panel">
                <h2>Recent error-log lines</h2>
                {live.errors.length === 0 ? <p className="muted">No error-log lines in this window{selected.sources.some(x => x.role === 'error') ? '' : ' (no error source configured)'}.</p> : <ul className="wm-events">{live.errors.slice(0, 15).map((e, i) => <li key={i}><span className="muted">{fmtClock(e.ts)}</span> <span className={`badge cat-${e.category}`}>{e.category}</span> {e.message}</li>)}</ul>}
              </div>
            </div>
            {s && (s.partialMinutes > 0 || s.listsTruncated) && <p className="hint">ℹ {s.partialMinutes > 0 ? `${s.partialMinutes} minute bucket(s) may be incomplete (bounded initial tail, rotation, skipped backlog or failing source). ` : ''}{s.listsTruncated ? 'Per-minute IP/URL lists hit their memory cap; top lists are lower bounds.' : ''}</p>}
          </>
        )
      )}

      {selected && tab === 'IP Explorer' && (running ? <IpExplorer monitor={selected} windowSecs={win} serverNow={live?.serverNow} focus={ipFocus} onFocus={setIpFocus} onShowRequests={f => { setRequestFilter(f); setTab('Requests'); }} /> : <Empty title="Monitoring is stopped">IP investigation uses the in-memory record window of a running monitor. Start monitoring; per-minute top IPs of the past are under History.</Empty>)}
      {selected && tab === 'Requests' && (running ? <RequestsView monitor={selected} filter={requestFilter} onFilter={setRequestFilter} windowSecs={win} serverNow={live?.serverNow} /> : <Empty title="Monitoring is stopped">Start monitoring to inspect recent requests.</Empty>)}
      {selected && tab === 'Diagnosis' && <DiagnosisView monitor={selected} running={running} />}
      {selected && tab === 'Alerts' && <AlertsView monitor={selected} />}
      {selected && tab === 'History' && <HistoryView monitor={selected} vhost={vhost} />}
      {selected && tab === 'Sources' && (
        <div className="panel">
          <h2>Log sources</h2>
          {!status ? <p className="muted">Source health is shown while monitoring runs.</p> : (
            <table className="dt-table" data-testid="wm-sources"><thead><tr><th>Source</th><th>Role</th><th>Status</th><th className="num">Offset / size</th><th className="num">Parsed</th><th className="num">Rejected</th><th>Rotations</th><th>Last read</th><th>Details</th></tr></thead>
              <tbody>{status.sources.map(x => <tr key={x.sourceId}>
                <td>{x.label}<br /><small className="mono muted">{x.path}</small></td><td>{x.role}</td>
                <td className={x.status === 'ok' ? 'ok' : x.status === 'lagging' || x.status === 'pending' ? 'warn' : 'crit'}>{SOURCE_LABEL[x.status]}</td>
                <td className="num">{formatBytes(x.offset)} / {formatBytes(x.size)}{x.backlogBytes > 0 ? <><br /><small>{formatBytes(x.backlogBytes)} behind</small></> : null}</td>
                <td className="num">{x.recordsParsed.toLocaleString()}</td><td className="num">{x.recordsRejected.toLocaleString()}</td>
                <td>{x.rotations} rot. · {x.truncations} trunc.{x.skippedBytes ? ` · ${formatBytes(x.skippedBytes)} skipped` : ''}</td>
                <td>{fmtClock(x.lastReadAt)}</td>
                <td className="small-text">{x.lastError ?? (x.lastParseError ? `last rejected line: ${x.lastParseError}` : '')}</td></tr>)}</tbody></table>
          )}
          {status && <p className="muted small-text">Investigation window: {status.ringSize.toLocaleString()} of {status.ringCapacity.toLocaleString()} recent records in memory (oldest {fmtTime(status.ringOldest)}). Server UTC offset {status.tzOffsetMin ?? '?'} min; server clock skew {status.clockSkewSecs}s. Late records (after their minute was saved): {status.lateRecords}.</p>}
        </div>
      )}
      {busy && <Spinner label="Working" />}
      {wizard && profiles.find(p => p.id === wizard.profileId) && (
        <MonitorWizard profile={profiles.find(p => p.id === wizard.profileId)!} session={sessions.find(x => x.profileId === wizard.profileId)} existing={wizard.existing}
          onClose={() => setWizard(undefined)}
          onSaved={async (c, startNow) => {
            setWizard(undefined); await reload(); setSelectedId(c.id); toast('success', `Saved ${c.name}`);
            if (startNow) { try { await webApi.start(c.id); toast('success', 'Monitoring started.'); setTimeout(fetchLive, 500); } catch (e) { toast('error', (e as AppError).message); } }
          }} />
      )}
    </section>
  );
}
