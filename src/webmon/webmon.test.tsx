// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const invoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({ invoke: (cmd: string, args?: unknown) => invoke(cmd, args) }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));

import { App } from '../App';
import { ToastProvider, ConfirmProvider } from '../components/ui';
import { MonitorWizard } from './MonitorWizard';
import { IpExplorer } from './WebInvestigate';
import { AlertsView, DiagnosisView, HistoryView } from './WebHealth';
import { buildWebReport } from './webReport';
import { cleanFilter, type LiveView, type MonitorConfig } from './api';
import { theme } from '../theme';

const profile = { id: 'srv-1', name: 'shop-prod', host: '10.0.0.5', port: 22, username: 'ops', authMethod: 'password', privateKeyPath: null, environment: 'production', notes: '' };
const session = { sessionId: 'ssh-1', profileId: 'srv-1', host: '10.0.0.5', port: 22, username: 'ops', environment: 'production', connectedAt: 1 };
const now = 1_800_000_000;

const config: MonitorConfig = {
  id: 'wm-1', profileId: 'srv-1', name: 'Shop web', template: 'apache-rhel', serverKind: 'apache', serviceName: 'httpd', serviceManager: 'systemd',
  vhosts: [{ id: 'vh-default', name: 'Default (port 80)', serverNames: [], port: 80, dedupPrimary: false }, { id: 'vh-ssl', name: 'TLS (port 443)', serverNames: [], port: 443, dedupPrimary: false }],
  sources: [
    { id: 's1', label: 'access_log', path: '/var/log/httpd/access_log', role: 'primary', formatKind: 'apache', format: '%h %l %u %t "%r" %>s %b', vhostId: 'vh-default' },
    { id: 's2', label: 'ssl_request_log', path: '/var/log/httpd/ssl_request_log', role: 'disabled', formatKind: 'apache', format: '%t %h', vhostId: 'vh-ssl' },
  ],
  trustedProxies: [], probe: { enabled: true, scheme: 'http', host: 'localhost', port: 80, path: '/', timeoutSecs: 10, insecureTls: false }, externalProbeUrl: null,
  status: { enabled: true, url: 'http://127.0.0.1/server-status?auto', maxWorkers: 256 },
  thresholds: { rpmSpikeFactor: 3, rpmSpikeMin: 300, errorRateWarn: 0.05, errorRateCrit: 0.2, minRequestsForRate: 30, workerUtilWarn: 0.8, workerUtilCrit: 0.95, tcpConnWarn: 500, tcpConnCrit: 1500, ipShareWarn: 0.3, notFoundPerIpWarn: 100, errorLogBurstPerMin: 50, probeTimeoutConsecutive: 2, consecutiveSamples: 2, cooldownSecs: 600 },
  limits: { intervalSecs: 10, healthIntervalSecs: 30, initialTailBytes: 1048576, maxBytesPerCycle: 4194304, maxRecordsPerCycle: 50000, maxBacklogBytes: 67108864, commandTimeoutSecs: 20, recordsInMemory: 20000, tcpPorts: [80, 443] },
  retention: { days: 7, maxMb: 200 }, useSudo: false, useStoredPasswordForSudo: false, tzOffsetMin: null, created: 1, updated: 1,
};

function summary(over: Partial<LiveView['summary']> = {}): LiveView['summary'] {
  return {
    from: now - 299, to: now, requests: 600, status: [0, 0, 500, 20, 50, 30], errorRate: 0.05, clientErrorRate: 50 / 600, rps: 2, rpm: 120, peakRps: 9, bytes: 1000,
    uniqueIps: 42, uniqueIpsCapped: false, duration: null,
    topIps: [{ ip: '203.0.113.50', requests: 300, e4: 40, e5: 2, nf: 40, share: 0.5 }], topPaths: [{ path: '/index.php', requests: 400, e4: 0, e5: 30 }],
    topErrorPaths: [{ path: '/index.php', requests: 400, e4: 0, e5: 30 }], uaFamilies: [['Chrome', 500], ['curl', 100]], methods: [['GET', 590]], errorLines: 12,
    errorCategories: [['database', 4]], supplementary: 120, duplicates: 0, partialMinutes: 1, minutesWithData: 5,
    series: [0, 1, 2, 3, 4].map(i => ({ ts: now - 300 + i * 60, requests: 120, s2: 100, s3: 4, s4: 10, s5: 6, errorLines: 2, peakRps: 9, partial: i === 0, avgMs: null })), listsTruncated: false, ...over,
  };
}

function liveView(over: Partial<LiveView['status']> = {}): LiveView {
  return {
    status: {
      monitorId: 'wm-1', profileId: 'srv-1', name: 'Shop web', running: true, state: 'running', startedAt: now - 600, lastCycleAt: Math.floor(Date.now() / 1000), lastError: null, sshConnected: true,
      sources: [{ sourceId: 's1', label: 'access_log', path: '/var/log/httpd/access_log', role: 'primary', status: 'permission_denied', size: 0, offset: 0, mtime: 0, bytesIngested: 0, recordsParsed: 0, recordsRejected: 0, rotations: 0, truncations: 0, skippedBytes: 0, backlogBytes: 0, lastError: 'Permission denied while accessing /var/log/httpd/access_log — this is NOT an empty log.' }],
      cycles: 10, cycleMs: 120, recordsTotal: 600, rejectedTotal: 0, lateRecords: 0, ringSize: 600, ringCapacity: 20000, ringOldest: now - 600, dataThrough: now - 2, tzOffsetMin: 480, clockSkewSecs: 0,
      health: { ts: now - 10, sshOk: true, serviceActive: true, serviceDetail: 'active', probe: { ok: true, kind: 'ok', httpCode: 200, timeMs: 12, detail: '' }, status: { busyWorkers: 200, idleWorkers: 56, scoreboard: {}, scoreboardSlots: 256, maxWorkers: 256, utilization: 200 / 256 }, tcp: { total: 321, byState: { ESTABLISHED: 300, TIME_WAIT: 21 }, topRemotes: [], truncated: false } },
      activeAlerts: 1, stale: false, ...over,
    },
    summary: summary(), health: [], errors: [], alerts: [], events: [{ ts: now - 60, kind: 'rotation', source: 'access_log', detail: 'log rotated' }], serverNow: now, windowSecs: 300,
  };
}

function backend(over: Record<string, (a: any) => unknown> = {}) {
  invoke.mockImplementation(async (cmd: string, args: any) => {
    if (over[cmd]) return over[cmd](args);
    switch (cmd) {
      case 'list_profiles': return [profile];
      case 'list_sessions': return [session];
      case 'get_settings': return { aiEnabled: false, verifyTransfers: true, saveQueryHistory: true, theme: 'dark' };
      case 'server_dashboard': throw { code: 'unsupported', message: 'not in test' };
      case 'webmon_configs': return [config];
      case 'webmon_live': return liveView();
      case 'webmon_templates': return [{ id: 'apache-rhel', name: 'Apache — RHEL / CentOS', description: 'httpd', serverKind: 'apache', serviceName: 'httpd', logDir: '/var/log/httpd', statusUrl: '', defaultFormat: '' }];
      default: return null;
    }
  });
}

const wrap = (ui: React.ReactNode) => render(<ToastProvider><ConfirmProvider>{ui}</ConfirmProvider></ToastProvider>);

beforeEach(() => { invoke.mockReset(); (globalThis as any).ResizeObserver = class { observe() {} disconnect() {} }; });
afterEach(cleanup);

describe('Web Traffic page', () => {
  it('shows live metrics, permission-denied state, and never claims stale data is current', async () => {
    backend();
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Web Traffic/ }));
    expect((await screen.findByTestId('wm-rps')).textContent).toContain('2.00');
    expect((screen.getByTestId('wm-error-rate')).textContent).toContain('5.0%');
    expect(screen.getByText(/NOT empty logs/)).toBeTruthy();
    expect(screen.getByText('Not available')).toBeTruthy(); // no duration in format → never invented
    expect(screen.getByText(/120 supplementary lines excluded/)).toBeTruthy();
    expect(screen.getByText(/78% of 256/)).toBeTruthy();
    expect((screen.getByTestId('wm-state')).textContent).toContain('Running');
    fireEvent.click(screen.getByRole('tab', { name: 'Sources' }));
    expect((await screen.findByTestId('wm-sources')).textContent).toContain('Permission denied');
  });

  it('marks a disconnected / stale monitor and the not-running state', async () => {
    backend({ webmon_live: () => liveView({ sshConnected: false, stale: true, state: 'waiting_for_ssh' }) });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Web Traffic/ }));
    expect(await screen.findByText(/Collection is paused/)).toBeTruthy();
    expect((screen.getByTestId('wm-state')).textContent).toContain('STALE');
    cleanup();
    backend({ webmon_live: () => { throw { code: 'not_running', message: 'Monitoring is not running' }; } });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Web Traffic/ }));
    expect(await screen.findByText('Monitoring is stopped')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Start monitoring' })).toBeTruthy();
  });

  it('empty state when nothing is configured', async () => {
    backend({ webmon_configs: () => [] });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Web Traffic/ }));
    expect(await screen.findByText('No web monitor configured')).toBeTruthy();
  });

  it('renders under the light theme', async () => {
    backend({ get_settings: () => ({ aiEnabled: false, verifyTransfers: true, saveQueryHistory: true, theme: 'light' }) });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Web Traffic/ }));
    await screen.findByTestId('wm-rps');
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe('light'));
    theme.set('dark');
  });
});

describe('Configuration wizard', () => {
  it('template → configure → validate → save and start', async () => {
    const saved = vi.fn();
    backend({
      webmon_new_config: () => ({ ...config, id: '' }),
      webmon_test_config: () => ({ ok: false, tzOffsetMin: 480, messages: ['Status endpoint: mod_status not usable: access to the status endpoint is forbidden from localhost.'], health: null,
        sources: [{ sourceId: 's1', label: 'access_log', path: '/var/log/httpd/access_log', role: 'primary', state: 'noread', sampleLines: 0, parsed: 0, rejected: 0, rejectExamples: [], hasDuration: false, hasVhost: false, message: 'Exists but is not readable by the SSH user (root:root mode 600). This is a permission problem, not an empty log.' }] }),
      webmon_save_config: (a: any) => ({ ...a.config, id: 'wm-new' }),
    });
    wrap(<MonitorWizard profile={profile as any} session={session as any} onClose={() => {}} onSaved={saved} />);
    fireEvent.click(await screen.findByText('Use template'));
    const path = await screen.findByLabelText('Path of access_log');
    fireEvent.change(path, { target: { value: '/srv/logs/access_log' } });
    fireEvent.change(screen.getByLabelText('Role of ssl_request_log'), { target: { value: 'supplementary' } });
    fireEvent.click(screen.getByText('Next: validate'));
    fireEvent.click(screen.getByText('Test configuration'));
    expect((await screen.findByTestId('config-test')).textContent).toContain('permission denied');
    expect(screen.getByText(/forbidden from localhost/)).toBeTruthy();
    fireEvent.click(screen.getByText('Save and start monitoring'));
    await waitFor(() => expect(saved).toHaveBeenCalled());
    const sent = invoke.mock.calls.find(c => c[0] === 'webmon_save_config')![1].config as MonitorConfig;
    expect(sent.sources[0].path).toBe('/srv/logs/access_log');
    expect(sent.sources[1].role).toBe('supplementary');
    expect(saved.mock.calls[0][1]).toBe(true);
    const test = invoke.mock.calls.find(c => c[0] === 'webmon_test_config')![1];
    expect(test.sessionId).toBe('ssh-1');
  });

  it('discovery is read-only and shows inactive files and explicit sudo choice', async () => {
    backend({
      webmon_discover: () => ({
        os: 'CentOS Linux release 7.9.2009 (Core)', sshUser: 'ops', sshGroups: 'ops wheel', tzOffsetMin: 480, serverKind: 'apache', version: 'Apache/2.4.6 (CentOS)', binary: 'httpd', mpm: 'prefork',
        serviceManager: 'systemd', serviceName: 'httpd', serviceState: 'active', configRoot: '/etc/httpd', mainConfig: '/etc/httpd/conf/httpd.conf', activeFiles: ['/etc/httpd/conf/httpd.conf'], inactiveFiles: ['/etc/httpd/conf.d/old.conf.bak'],
        activeListMethod: 'dump_includes', vhosts: [], logs: [{ path: '/var/log/httpd/access_log', kind: 'access', formatName: 'combined_proxy', format: '%h', formatKind: 'apache', vhost: 'global', piped: false, conditional: false, definedIn: '/etc/httpd/conf/httpd.conf' }],
        logFormats: {}, statusModuleLoaded: true, statusLocation: '/server-status', statusLocationFile: '/etc/httpd/conf.d/server-status.conf', statusAccessRules: ['Require local'], extendedStatus: null,
        maxRequestWorkers: null, maxWorkersSource: '', listeningPorts: [22, 80, 443], fileChecks: [{ path: '/var/log/httpd/access_log', state: 'noread', size: 1300000, owner: 'root:root', mode: '600' }],
        rotation: ['dateext'], vhostDump: [], notes: ['A server-status handler is configured; accessibility from localhost is confirmed only by Test configuration.'], errors: [], suggested: { ...config, id: '' },
      }),
    });
    wrap(<MonitorWizard profile={profile as any} session={session as any} onClose={() => {}} onSaved={() => {}} />);
    fireEvent.click(await screen.findByLabelText(/Use sudo for read-only discovery/));
    fireEvent.click(screen.getByText('Discover configuration'));
    expect(await screen.findByText(/Apache\/2.4.6/)).toBeTruthy();
    expect(screen.getByText(/does NOT load/)).toBeTruthy();
    expect(screen.getByText(/permission denied/)).toBeTruthy();
    expect(screen.getByText(/not explicitly configured/)).toBeTruthy();
    const call = invoke.mock.calls.find(c => c[0] === 'webmon_discover')![1];
    expect(call).toEqual({ sessionId: 'ssh-1', useSudo: true, useStoredPasswordForSudo: false });
  });
});

describe('Investigation, diagnosis, alerts, history', () => {
  it('IP explorer sends CIDR filters and shows evidence labels (never "malicious")', async () => {
    backend({
      webmon_investigate: () => ({ rows: [{ ip: '2001:db8::9', requests: 40, rpm: 40, firstSeen: now - 60, lastSeen: now, status: [0, 0, 0, 0, 40, 0], notFound: 0, authFailures: 40, distinctPaths: 1, max10s: 10, share: 1, topUa: 'x', labels: [{ label: 'Repeated authentication failures', evidence: '40 responses with 401/403' }] }], matchedRecords: 40, scannedRecords: 100, ringOldest: now - 600, ringNewest: now, ringCapacity: 20000, truncated: false }),
      webmon_ip_detail: () => ({ row: null, timeline: [], topPaths: [], userAgents: [], methods: [], recent: [] }),
    });
    wrap(<IpExplorer monitor={config} windowSecs={300} serverNow={now} onFocus={() => {}} onShowRequests={() => {}} />);
    expect(await screen.findByText('Repeated authentication failures')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Filter CIDR'), { target: { value: '2001:db8::/32' } });
    fireEvent.change(screen.getByLabelText('Filter status'), { target: { value: '4xx' } });
    fireEvent.click(screen.getByText('Apply'));
    await waitFor(() => expect(invoke.mock.calls.some(c => c[0] === 'webmon_investigate' && c[1].filter.cidr === '2001:db8::/32' && c[1].filter.status === '4xx')).toBe(true));
    expect(document.body.textContent?.toLowerCase()).not.toContain('malicious ip');
    expect((screen.getByTestId('ip-coverage')).textContent).toContain('not a maliciousness verdict');
  });

  it('diagnosis shows evidence, confidence and missing signals', async () => {
    backend({ webmon_diagnose: () => ({ generatedAt: now, state: 'apache_running_http_timeout', headline: 'Web server is running but HTTP requests time out', signals: [['Service', 'active']], missingSignals: ['External probe not configured'], findings: [{ code: 'http_timeout', title: 'Web server is running but HTTP requests time out', severity: 'critical', confidence: 'high', evidence: ['Local probe timed out (2 consecutive sample(s))'] }] }) });
    wrap(<DiagnosisView monitor={config} running />);
    expect(await screen.findByText('Running, but HTTP times out')).toBeTruthy();
    expect(screen.getByText('confidence: high')).toBeTruthy();
    expect(screen.getByText('External probe not configured')).toBeTruthy();
  });

  it('alerts can be acknowledged', async () => {
    let acked = false;
    backend({
      webmon_alerts: () => [{ id: 'al-1', monitorId: 'wm-1', rule: 'http_5xx_spike', severity: 'critical', title: 'HTTP 5xx spike', message: '30% 5xx', firstTs: now - 60, lastTs: now, resolvedTs: null, acknowledged: acked, acknowledgedTs: acked ? now : null }],
      webmon_ack_alert: () => { acked = true; return null; },
    });
    wrap(<AlertsView monitor={config} />);
    fireEvent.click(await screen.findByText('Acknowledge'));
    await waitFor(() => expect(invoke.mock.calls.some(c => c[0] === 'webmon_ack_alert' && c[1].alertId === 'al-1')).toBe(true));
    await waitFor(() => expect(screen.queryByText('Acknowledge')).toBeNull());
  });

  it('history shows gaps as gaps and exports CSV', async () => {
    backend({
      webmon_history: () => ({ summary: summary(), gaps: [{ from: now - 3600, to: now - 1800 }], health: [], events: [], alerts: [], first: now - 1800, last: now, minutesRecorded: 30 }),
      webmon_usage: () => ({ bytes: 2048, files: 3, oldestDay: '20270115' }),
      webmon_export_csv: () => 'C:\\exports\\h.csv',
    });
    wrap(<HistoryView monitor={config} vhost="" />);
    expect(await screen.findByText(/1 gap\(s\), 30 min without data/)).toBeTruthy();
    fireEvent.click(screen.getByText('Export per-minute CSV'));
    await waitFor(() => expect(invoke.mock.calls.some(c => c[0] === 'webmon_export_csv' && c[1].request.kind === 'history')).toBe(true));
  });

  it('incident report PDF builds from collected data', () => {
    const lv = liveView();
    const doc = buildWebReport({ server: 'ops@10.0.0.5:22', environment: 'production', monitor: 'Shop web', vhost: 'All', windowLabel: 'Last 5 min', summary: lv.summary, status: lv.status, gaps: [{ from: now - 600, to: now - 300 }], alerts: [], sources: lv.status.sources, health: [lv.status.health!],
      diagnosis: { generatedAt: now, state: 'healthy', headline: 'No problem detected', findings: [], missingSignals: ['x'], signals: [] },
      ip: { ip: '203.0.113.50', detail: { row: null, timeline: [], topPaths: [], userAgents: [], methods: [], recent: [] } } });
    expect(doc.getNumberOfPages()).toBeGreaterThanOrEqual(2);
    expect(doc.output('datauristring').startsWith('data:application/pdf')).toBe(true);
  });

  it('cleanFilter drops empty fields', () => {
    expect(cleanFilter({ ip: '', cidr: '10.0.0.0/8', status: undefined })).toEqual({ cidr: '10.0.0.0/8' });
  });
});
