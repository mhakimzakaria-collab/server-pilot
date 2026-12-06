import { useEffect, useState } from 'react';
import { type AppError, type ServerProfile, type SessionInfo, formatBytes } from '../api';
import { ErrorBox, Modal, Spinner } from '../components/ui';
import { type ConfigTest, type Discovery, type LogSourceConfig, type MonitorConfig, type SourceRole, type Template, fmtTime, webApi } from './api';

type Step = 'start' | 'discover' | 'configure' | 'validate';
const STEPS: { id: Step; label: string }[] = [
  { id: 'start', label: '1 · Source' }, { id: 'discover', label: '2 · Discover & review' }, { id: 'configure', label: '3 · Configure' }, { id: 'validate', label: '4 · Validate & save' },
];
const ROLE_HELP: Record<SourceRole, string> = {
  primary: 'Counted in request totals',
  supplementary: 'Parsed and shown per source; excluded from totals (prevents double counting)',
  error: 'Error log: error bursts and diagnosis evidence',
  disabled: 'Not read',
};

function newId(prefix: string) { return `${prefix}-${Math.random().toString(16).slice(2, 10)}${Date.now().toString(16).slice(-6)}`; }

export function MonitorWizard({ profile, session, existing, onClose, onSaved }: {
  profile: ServerProfile; session?: SessionInfo; existing?: MonitorConfig; onClose: () => void; onSaved: (c: MonitorConfig, start: boolean) => void;
}) {
  const [step, setStep] = useState<Step>(existing ? 'configure' : 'start');
  const [templates, setTemplates] = useState<Template[]>([]);
  const [template, setTemplate] = useState('apache-rhel');
  const [config, setConfig] = useState<MonitorConfig | undefined>(existing);
  const [discovery, setDiscovery] = useState<Discovery>();
  const [useSudo, setUseSudo] = useState(false);
  const [useStored, setUseStored] = useState(false);
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<AppError>();
  const [test, setTest] = useState<ConfigTest>();

  useEffect(() => { webApi.templates().then(setTemplates).catch(e => setError(e)); }, []);

  const run = async <T,>(label: string, f: () => Promise<T>): Promise<T | undefined> => {
    setBusy(label); setError(undefined);
    try { return await f(); } catch (e) { setError(e as AppError); return undefined; } finally { setBusy(undefined); }
  };

  const fromTemplate = async () => {
    const c = await run('Loading template', () => webApi.newConfig(profile.id, template));
    if (c) { setConfig(c); setStep('configure'); }
  };
  const discover = async () => {
    if (!session) return;
    const d = await run('Discovering (read-only)', () => webApi.discover(session.sessionId, useSudo, useStored));
    if (d) {
      setDiscovery(d);
      if (d.suggested) setConfig({ ...d.suggested, useSudo, useStoredPasswordForSudo: useStored });
      setStep('discover');
    }
  };
  const validate = async () => {
    if (!config || !session) return;
    const t = await run('Testing configuration', () => webApi.testConfig(session.sessionId, config));
    if (t) setTest(t);
  };
  const save = async (start: boolean) => {
    if (!config) return;
    const saved = await run('Saving', () => webApi.saveConfig(config));
    if (saved) onSaved(saved, start);
  };

  const set = (patch: Partial<MonitorConfig>) => setConfig(c => (c ? { ...c, ...patch } : c));
  const setSource = (i: number, patch: Partial<LogSourceConfig>) => setConfig(c => c && { ...c, sources: c.sources.map((s, j) => (j === i ? { ...s, ...patch } : s)) });
  const num = (v: string, fallback: number) => { const n = Number(v); return Number.isFinite(n) ? n : fallback; };

  return (
    <Modal title={existing ? `Edit web monitor — ${existing.name}` : `New web monitor — ${profile.name}`} onClose={onClose} wide>
      <div className="wm-steps" role="tablist" aria-label="Wizard steps">
        {STEPS.map(s => <span key={s.id} role="tab" aria-selected={step === s.id} className={`wm-step ${step === s.id ? 'selected' : ''}`}>{s.label}</span>)}
      </div>
      <ErrorBox error={error} />
      {busy && <p className="muted"><Spinner label={busy} /> {busy}…</p>}

      {step === 'start' && (
        <div className="wm-grid">
          <div className="panel">
            <h3>Discover from the server (recommended)</h3>
            <p className="muted">Reads the active web server configuration over SSH: OS, server type and version, service, active virtual hosts, LogFormat/CustomLog/ErrorLog, mod_status, permissions and log rotation. <strong>Read-only</strong> — nothing is changed on the server.</p>
            <label className="check"><input type="checkbox" checked={useSudo} onChange={e => setUseSudo(e.target.checked)} /> Use sudo for read-only discovery and log reads (sudo -n)</label>
            {useSudo && <label className="check"><input type="checkbox" checked={useStored} onChange={e => setUseStored(e.target.checked)} /> Allow the stored sudo/SSH password for sudo</label>}
            <button disabled={!session || !!busy} onClick={discover}>{session ? 'Discover configuration' : 'Connect to discover'}</button>
          </div>
          <div className="panel">
            <h3>Start from a template</h3>
            {templates.map(t => (
              <label key={t.id} className="wm-template">
                <input type="radio" name="tpl" checked={template === t.id} onChange={() => setTemplate(t.id)} />
                <span><strong>{t.name}</strong><small className="muted">{t.description}</small></span>
              </label>
            ))}
            <button className="secondary" disabled={!!busy} onClick={fromTemplate}>Use template</button>
            <p className="muted small-text">Templates are suggestions only; review every path and format.</p>
          </div>
        </div>
      )}

      {step === 'discover' && discovery && (
        <div className="wm-discovery">
          <dl className="wm-facts">
            <dt>OS</dt><dd>{discovery.os || '—'}</dd>
            <dt>Web server</dt><dd>{discovery.serverKind ?? 'not found'} {discovery.version} {discovery.mpm && `· MPM ${discovery.mpm}`}</dd>
            <dt>Service</dt><dd>{discovery.serviceName || '—'} ({discovery.serviceManager}) · {discovery.serviceState || 'unknown'}</dd>
            <dt>SSH user</dt><dd>{discovery.sshUser} · groups: {discovery.sshGroups}</dd>
            <dt>Server time zone</dt><dd>{discovery.tzOffsetMin == null ? 'unknown' : `UTC${discovery.tzOffsetMin >= 0 ? '+' : '-'}${String(Math.floor(Math.abs(discovery.tzOffsetMin) / 60)).padStart(2, '0')}:${String(Math.abs(discovery.tzOffsetMin) % 60).padStart(2, '0')}`}</dd>
            <dt>Active config</dt><dd>{discovery.activeFiles.length} file(s) via {discovery.activeListMethod === 'dump_includes' ? 'httpd -t -D DUMP_INCLUDES' : discovery.activeListMethod}</dd>
            <dt>mod_status</dt><dd>{discovery.statusModuleLoaded ? 'loaded' : discovery.statusModuleLoaded === false ? 'not loaded' : 'unknown'}{discovery.statusLocation ? ` · handler at ${discovery.statusLocation} (${discovery.statusLocationFile})` : ' · no handler found'}{discovery.statusAccessRules.length ? ` · ${discovery.statusAccessRules.join('; ')}` : ''}</dd>
            <dt>MaxRequestWorkers</dt><dd>{discovery.maxRequestWorkers ?? 'not explicitly configured (utilization will not be computed unless you enter it)'} {discovery.maxWorkersSource && <small className="muted">({discovery.maxWorkersSource})</small>}</dd>
            <dt>Listening ports</dt><dd>{discovery.listeningPorts.join(', ') || '—'}</dd>
            <dt>Log rotation</dt><dd>{discovery.rotation.join(', ') || 'no logrotate config readable'}</dd>
          </dl>
          {discovery.errors.map(e => <div key={e} className="banner warnbox">⚠ {e}</div>)}
          {discovery.notes.map(n => <p key={n} className="hint">ℹ {n}</p>)}
          <h3>Log files found in the active configuration</h3>
          <table className="dt-table"><thead><tr><th>Path</th><th>Kind</th><th>Format</th><th>Virtual host</th><th>Access</th></tr></thead>
            <tbody>{discovery.logs.map(l => {
              const fc = discovery.fileChecks.find(f => f.path === l.path);
              return <tr key={l.path + l.vhost + l.kind}><td className="mono">{l.path}{l.piped && ' (piped — unsupported)'}</td><td>{l.kind}</td><td className="mono ellipsis" title={l.format ?? ''}>{l.formatName ?? (l.format ? 'inline' : '—')}</td><td>{discovery.vhosts.find(v => v.id === l.vhost)?.name ?? 'main server'}</td>
                <td className={fc?.state === 'readable' ? 'ok' : 'crit'}>{fc ? `${fc.state === 'noread' ? 'permission denied' : fc.state}${fc.size != null ? ` · ${formatBytes(fc.size)}` : ''}` : '—'}</td></tr>;
            })}</tbody></table>
          {discovery.inactiveFiles.length > 0 && <details><summary>{discovery.inactiveFiles.length} file(s) in include directories that Apache does NOT load (ignored)</summary><ul className="mono small-text">{discovery.inactiveFiles.slice(0, 100).map(f => <li key={f}>{f}</li>)}</ul></details>}
          {discovery.vhostDump.length > 0 && <details><summary>Virtual host map (httpd -S)</summary><pre className="output">{discovery.vhostDump.join('\n')}</pre></details>}
          <div className="modal-actions"><button className="secondary" onClick={() => setStep('start')}>Back</button><button onClick={() => setStep('configure')} disabled={!config}>Review configuration</button></div>
        </div>
      )}

      {step === 'configure' && config && (
        <div className="wm-config">
          <div className="wm-grid">
            <label className="field">Monitor name<input value={config.name} onChange={e => set({ name: e.target.value })} /></label>
            <label className="field">Service name<input value={config.serviceName} placeholder="httpd / apache2 / nginx" onChange={e => set({ serviceName: e.target.value })} /></label>
            <label className="field">Service manager<select value={config.serviceManager} onChange={e => set({ serviceManager: e.target.value })}><option value="">auto-detect</option><option value="systemd">systemd</option><option value="sysv">SysV (service)</option></select></label>
            <label className="field">Server type<select value={config.serverKind} onChange={e => set({ serverKind: e.target.value as MonitorConfig['serverKind'] })}><option value="apache">Apache</option><option value="nginx">Nginx</option><option value="custom">Custom</option></select></label>
          </div>
          <h3>Virtual hosts</h3>
          <table className="dt-table"><thead><tr><th>Name</th><th>Server names</th><th>Port</th><th title="Best-effort duplicate suppression across several primary sources">Dedup primaries</th></tr></thead>
            <tbody>{config.vhosts.map((v, i) => <tr key={v.id}>
              <td><input aria-label={`Virtual host ${i + 1} name`} value={v.name} onChange={e => set({ vhosts: config.vhosts.map((x, j) => j === i ? { ...x, name: e.target.value } : x) })} /></td>
              <td><input value={v.serverNames.join(' ')} onChange={e => set({ vhosts: config.vhosts.map((x, j) => j === i ? { ...x, serverNames: e.target.value.split(/\s+/).filter(Boolean) } : x) })} /></td>
              <td><input type="number" value={v.port ?? ''} onChange={e => set({ vhosts: config.vhosts.map((x, j) => j === i ? { ...x, port: e.target.value ? Number(e.target.value) : null } : x) })} /></td>
              <td><input type="checkbox" checked={v.dedupPrimary} onChange={e => set({ vhosts: config.vhosts.map((x, j) => j === i ? { ...x, dedupPrimary: e.target.checked } : x) })} /></td></tr>)}</tbody></table>
          <button className="secondary small" onClick={() => set({ vhosts: [...config.vhosts, { id: newId('vh'), name: 'New virtual host', serverNames: [], port: null, dedupPrimary: false }] })}>+ Virtual host</button>

          <h3>Log sources</h3>
          <p className="muted small-text">Counting rule: only <strong>Primary</strong> sources add to request totals. A file must appear once. ssl_request_log normally duplicates ssl_access_log — keep it Disabled or Supplementary.</p>
          <div className="wm-sources">
            {config.sources.map((s, i) => (
              <fieldset key={s.id} className="wm-source">
                <legend>{s.label || `Source ${i + 1}`}</legend>
                <div className="wm-grid">
                  <label className="field">Label<input value={s.label} onChange={e => setSource(i, { label: e.target.value })} /></label>
                  <label className="field">Path<input aria-label={`Path of ${s.label}`} className="mono" value={s.path} onChange={e => setSource(i, { path: e.target.value })} /></label>
                  <label className="field">Role<select aria-label={`Role of ${s.label}`} value={s.role} onChange={e => setSource(i, { role: e.target.value as SourceRole })} title={ROLE_HELP[s.role]}>{(['primary', 'supplementary', 'error', 'disabled'] as SourceRole[]).map(r => <option key={r} value={r}>{r}</option>)}</select></label>
                  <label className="field">Virtual host<select value={s.vhostId} onChange={e => setSource(i, { vhostId: e.target.value })}>{config.vhosts.map(v => <option key={v.id} value={v.id}>{v.name}</option>)}</select></label>
                  <label className="field">Format type<select value={s.formatKind} onChange={e => setSource(i, { formatKind: e.target.value as LogSourceConfig['formatKind'] })}><option value="apache">Apache LogFormat</option><option value="nginx">Nginx log_format</option></select></label>
                </div>
                {s.role !== 'error' && s.role !== 'disabled' && <label className="field">Format string<input aria-label={`Format of ${s.label}`} className="mono" value={s.format} onChange={e => setSource(i, { format: e.target.value })} /></label>}
                <small className="muted">{ROLE_HELP[s.role]}</small>
                <button className="secondary small" onClick={() => set({ sources: config.sources.filter((_, j) => j !== i) })}>Remove</button>
              </fieldset>
            ))}
          </div>
          <button className="secondary small" onClick={() => set({ sources: [...config.sources, { id: newId('src'), label: 'access_log', path: '', role: 'primary', formatKind: config.serverKind === 'nginx' ? 'nginx' : 'apache', format: config.serverKind === 'nginx' ? '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"' : '%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"', vhostId: config.vhosts[0]?.id ?? '' }] })}>+ Log source</button>

          <h3>Client IP attribution</h3>
          <label className="field">Trusted proxies (IP/CIDR, space separated). Forwarded headers (X-Forwarded-For, %&#123;X-Client-IP&#125;i) are used <strong>only</strong> when the TCP peer is one of these.
            <input className="mono" value={config.trustedProxies.join(' ')} placeholder="e.g. 10.0.0.0/8" onChange={e => set({ trustedProxies: e.target.value.split(/\s+/).filter(Boolean) })} /></label>

          <h3>Health</h3>
          <div className="wm-grid">
            <label className="check"><input type="checkbox" checked={config.probe.enabled} onChange={e => set({ probe: { ...config.probe, enabled: e.target.checked } })} /> Local HTTP probe (on the server, via SSH)</label>
            <label className="field">Scheme<select value={config.probe.scheme} onChange={e => set({ probe: { ...config.probe, scheme: e.target.value as 'http' | 'https' } })}><option>http</option><option>https</option></select></label>
            <label className="field">Host header / SNI<input value={config.probe.host} onChange={e => set({ probe: { ...config.probe, host: e.target.value } })} /></label>
            <label className="field">Port<input type="number" value={config.probe.port} onChange={e => set({ probe: { ...config.probe, port: num(e.target.value, 80) } })} /></label>
            <label className="field">Path<input value={config.probe.path} onChange={e => set({ probe: { ...config.probe, path: e.target.value } })} /></label>
            <label className="field">Timeout (s)<input type="number" value={config.probe.timeoutSecs} onChange={e => set({ probe: { ...config.probe, timeoutSecs: num(e.target.value, 10) } })} /></label>
            <label className="check"><input type="checkbox" checked={config.probe.insecureTls} onChange={e => set({ probe: { ...config.probe, insecureTls: e.target.checked } })} /> Skip TLS verification for the local probe only</label>
            <label className="field">External probe URL (from this PC, optional)<input value={config.externalProbeUrl ?? ''} placeholder="https://www.example.com/" onChange={e => set({ externalProbeUrl: e.target.value || null })} /></label>
            <label className="check"><input type="checkbox" checked={config.status.enabled} onChange={e => set({ status: { ...config.status, enabled: e.target.checked } })} /> Apache mod_status (requested on the server's loopback only)</label>
            <label className="field">Status URL<input className="mono" value={config.status.url} onChange={e => set({ status: { ...config.status, url: e.target.value } })} /></label>
            <label className="field">MaxRequestWorkers (for utilization %)<input type="number" value={config.status.maxWorkers ?? ''} placeholder="unknown" onChange={e => set({ status: { ...config.status, maxWorkers: e.target.value ? Number(e.target.value) : null } })} /></label>
            <label className="field">TCP ports to count<input value={config.limits.tcpPorts.join(' ')} onChange={e => set({ limits: { ...config.limits, tcpPorts: e.target.value.split(/[\s,]+/).filter(Boolean).map(Number).filter(n => n > 0 && n < 65536) } })} /></label>
          </div>

          <details>
            <summary>Collection limits, retention and alert thresholds</summary>
            <div className="wm-grid">
              <label className="field">Log poll interval (s)<input type="number" value={config.limits.intervalSecs} onChange={e => set({ limits: { ...config.limits, intervalSecs: num(e.target.value, 10) } })} /></label>
              <label className="field">Health interval (s)<input type="number" value={config.limits.healthIntervalSecs} onChange={e => set({ limits: { ...config.limits, healthIntervalSecs: num(e.target.value, 30) } })} /></label>
              <label className="field">Initial tail (bytes)<input type="number" value={config.limits.initialTailBytes} onChange={e => set({ limits: { ...config.limits, initialTailBytes: num(e.target.value, 1048576) } })} /></label>
              <label className="field">Max bytes per cycle<input type="number" value={config.limits.maxBytesPerCycle} onChange={e => set({ limits: { ...config.limits, maxBytesPerCycle: num(e.target.value, 4194304) } })} /></label>
              <label className="field">Max records per cycle<input type="number" value={config.limits.maxRecordsPerCycle} onChange={e => set({ limits: { ...config.limits, maxRecordsPerCycle: num(e.target.value, 50000) } })} /></label>
              <label className="field">Skip-ahead backlog (bytes)<input type="number" value={config.limits.maxBacklogBytes} onChange={e => set({ limits: { ...config.limits, maxBacklogBytes: num(e.target.value, 67108864) } })} /></label>
              <label className="field">Records kept for investigation<input type="number" value={config.limits.recordsInMemory} onChange={e => set({ limits: { ...config.limits, recordsInMemory: num(e.target.value, 20000) } })} /></label>
              <label className="field">Retention<select value={[1, 7, 30].includes(config.retention.days) ? String(config.retention.days) : 'custom'} onChange={e => e.target.value !== 'custom' && set({ retention: { ...config.retention, days: Number(e.target.value) } })}><option value="1">1 day</option><option value="7">7 days</option><option value="30">30 days</option><option value="custom">Custom</option></select></label>
              <label className="field">Retention days (custom)<input type="number" value={config.retention.days} onChange={e => set({ retention: { ...config.retention, days: num(e.target.value, 7) } })} /></label>
              <label className="field">Storage quota (MB)<input type="number" value={config.retention.maxMb} onChange={e => set({ retention: { ...config.retention, maxMb: num(e.target.value, 200) } })} /></label>
              <label className="field">5xx warn rate<input type="number" step="0.01" value={config.thresholds.errorRateWarn} onChange={e => set({ thresholds: { ...config.thresholds, errorRateWarn: num(e.target.value, 0.05) } })} /></label>
              <label className="field">5xx critical rate<input type="number" step="0.01" value={config.thresholds.errorRateCrit} onChange={e => set({ thresholds: { ...config.thresholds, errorRateCrit: num(e.target.value, 0.2) } })} /></label>
              <label className="field">Spike factor × baseline<input type="number" step="0.5" value={config.thresholds.rpmSpikeFactor} onChange={e => set({ thresholds: { ...config.thresholds, rpmSpikeFactor: num(e.target.value, 3) } })} /></label>
              <label className="field">Spike minimum req/min<input type="number" value={config.thresholds.rpmSpikeMin} onChange={e => set({ thresholds: { ...config.thresholds, rpmSpikeMin: num(e.target.value, 300) } })} /></label>
              <label className="field">TCP warn / critical<span className="row"><input type="number" value={config.thresholds.tcpConnWarn} onChange={e => set({ thresholds: { ...config.thresholds, tcpConnWarn: num(e.target.value, 500) } })} /><input type="number" value={config.thresholds.tcpConnCrit} onChange={e => set({ thresholds: { ...config.thresholds, tcpConnCrit: num(e.target.value, 1500) } })} /></span></label>
              <label className="field">Worker util warn / critical<span className="row"><input type="number" step="0.05" value={config.thresholds.workerUtilWarn} onChange={e => set({ thresholds: { ...config.thresholds, workerUtilWarn: num(e.target.value, 0.8) } })} /><input type="number" step="0.05" value={config.thresholds.workerUtilCrit} onChange={e => set({ thresholds: { ...config.thresholds, workerUtilCrit: num(e.target.value, 0.95) } })} /></span></label>
              <label className="field">Single-IP share warn<input type="number" step="0.05" value={config.thresholds.ipShareWarn} onChange={e => set({ thresholds: { ...config.thresholds, ipShareWarn: num(e.target.value, 0.3) } })} /></label>
              <label className="field">404s per IP (5 min)<input type="number" value={config.thresholds.notFoundPerIpWarn} onChange={e => set({ thresholds: { ...config.thresholds, notFoundPerIpWarn: num(e.target.value, 100) } })} /></label>
              <label className="field">Error-log lines/min<input type="number" value={config.thresholds.errorLogBurstPerMin} onChange={e => set({ thresholds: { ...config.thresholds, errorLogBurstPerMin: num(e.target.value, 50) } })} /></label>
              <label className="field">Consecutive samples<input type="number" value={config.thresholds.consecutiveSamples} onChange={e => set({ thresholds: { ...config.thresholds, consecutiveSamples: num(e.target.value, 2) } })} /></label>
              <label className="field">Alert cooldown (s)<input type="number" value={config.thresholds.cooldownSecs} onChange={e => set({ thresholds: { ...config.thresholds, cooldownSecs: num(e.target.value, 600) } })} /></label>
            </div>
            <label className="check"><input type="checkbox" checked={config.useSudo} onChange={e => set({ useSudo: e.target.checked })} /> Read logs with sudo (explicit; read-only commands)</label>
            {config.useSudo && <label className="check"><input type="checkbox" checked={config.useStoredPasswordForSudo} onChange={e => set({ useStoredPasswordForSudo: e.target.checked })} /> Allow the stored sudo/SSH password (otherwise sudo -n)</label>}
          </details>
          <div className="modal-actions">
            {!existing && <button className="secondary" onClick={() => setStep(discovery ? 'discover' : 'start')}>Back</button>}
            <button onClick={() => { setTest(undefined); setStep('validate'); }}>Next: validate</button>
          </div>
        </div>
      )}

      {step === 'validate' && config && (
        <div>
          <p className="muted">Test configuration verifies paths, permissions, parser compatibility against recent lines, and the optional health probe and status endpoint. Read-only.</p>
          <button disabled={!session || !!busy} onClick={validate}>{session ? 'Test configuration' : 'Connect to test'}</button>
          {test && (
            <div className="wm-test" data-testid="config-test">
              <p className={test.ok ? 'ok' : 'crit'}><strong>{test.ok ? '✓ All enabled sources are readable and parse.' : '⚠ Some checks failed — review below.'}</strong></p>
              <table className="dt-table"><thead><tr><th>Source</th><th>Access</th><th className="num">Sample</th><th className="num">Parsed</th><th className="num">Rejected</th><th>Range</th><th>Result</th></tr></thead>
                <tbody>{test.sources.map(s => <tr key={s.sourceId}><td>{s.label}<br /><small className="mono muted">{s.path}</small></td><td className={s.state === 'readable' ? 'ok' : 'crit'}>{s.state === 'noread' ? 'permission denied' : s.state}</td><td className="num">{s.sampleLines}</td><td className="num">{s.parsed}</td><td className="num">{s.rejected}</td><td className="small-text">{s.firstTs ? `${fmtTime(s.firstTs)} – ${fmtTime(s.lastTs)}` : '—'}</td>
                  <td>{s.message}{s.role !== 'error' && s.parsed > 0 && <small className="muted"><br />duration: {s.hasDuration ? 'yes' : 'Not available in format'}</small>}{s.rejectExamples.length > 0 && <details><summary>Rejected examples</summary><pre className="output">{s.rejectExamples.join('\n')}</pre></details>}</td></tr>)}</tbody></table>
              {test.health && (
                <dl className="wm-facts">
                  <dt>Service</dt><dd>{test.health.serviceActive == null ? 'unknown' : test.health.serviceActive ? 'active' : `not active (${test.health.serviceDetail})`}</dd>
                  <dt>Local probe</dt><dd>{test.health.probe ? `${test.health.probe.kind}${test.health.probe.httpCode ? ` · HTTP ${test.health.probe.httpCode}` : ''}${test.health.probe.timeMs != null ? ` · ${test.health.probe.timeMs.toFixed(0)} ms` : ''} ${test.health.probe.detail}` : 'disabled'}</dd>
                  <dt>mod_status</dt><dd>{test.health.status ? `OK · ${test.health.status.busyWorkers} busy / ${test.health.status.idleWorkers} idle` : test.health.statusError ?? 'disabled'}</dd>
                  <dt>TCP</dt><dd>{test.health.tcp ? `${test.health.tcp.total} connections on ${config.limits.tcpPorts.join(', ')}` : test.health.tcpError ?? '—'}</dd>
                </dl>
              )}
              {test.messages.map(m => <p key={m} className="hint">ℹ {m}</p>)}
            </div>
          )}
          <div className="modal-actions">
            <button className="secondary" onClick={() => setStep('configure')}>Back</button>
            <button className="secondary" disabled={!!busy} onClick={() => save(false)}>Save</button>
            <button disabled={!!busy || !session} onClick={() => save(true)}>Save and start monitoring</button>
          </div>
        </div>
      )}
    </Modal>
  );
}
