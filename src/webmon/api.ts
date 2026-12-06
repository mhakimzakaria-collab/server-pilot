// Typed wrappers for the Web Traffic & Health Monitor commands (read-only module).
import { call } from '../api';

export type ServerKind = 'apache' | 'nginx' | 'custom';
export type SourceRole = 'primary' | 'supplementary' | 'error' | 'disabled';
export type FormatKind = 'apache' | 'nginx';

export interface LogSourceConfig { id: string; label: string; path: string; role: SourceRole; formatKind: FormatKind; format: string; vhostId: string }
export interface VirtualHostConfig { id: string; name: string; serverNames: string[]; port?: number | null; dedupPrimary: boolean }
export interface ProbeConfig { enabled: boolean; scheme: 'http' | 'https'; host: string; port: number; path: string; timeoutSecs: number; insecureTls: boolean }
export interface StatusConfig { enabled: boolean; url: string; maxWorkers?: number | null }
export interface Thresholds {
  rpmSpikeFactor: number; rpmSpikeMin: number; errorRateWarn: number; errorRateCrit: number; minRequestsForRate: number;
  workerUtilWarn: number; workerUtilCrit: number; tcpConnWarn: number; tcpConnCrit: number; ipShareWarn: number;
  notFoundPerIpWarn: number; errorLogBurstPerMin: number; probeTimeoutConsecutive: number; consecutiveSamples: number; cooldownSecs: number;
}
export interface Limits {
  intervalSecs: number; healthIntervalSecs: number; initialTailBytes: number; maxBytesPerCycle: number; maxRecordsPerCycle: number;
  maxBacklogBytes: number; commandTimeoutSecs: number; recordsInMemory: number; tcpPorts: number[];
}
export interface MonitorConfig {
  id: string; profileId: string; name: string; template: string; serverKind: ServerKind; serviceName: string; serviceManager: string;
  vhosts: VirtualHostConfig[]; sources: LogSourceConfig[]; trustedProxies: string[]; probe: ProbeConfig; externalProbeUrl?: string | null;
  status: StatusConfig; thresholds: Thresholds; limits: Limits; retention: { days: number; maxMb: number };
  useSudo: boolean; useStoredPasswordForSudo: boolean; tzOffsetMin?: number | null; created: number; updated: number;
}
export interface Template { id: string; name: string; description: string; serverKind: ServerKind; serviceName: string; logDir: string; statusUrl: string; defaultFormat: string }

export interface DiscoveredLog { path: string; kind: 'access' | 'error'; formatName?: string | null; format?: string | null; formatKind?: FormatKind | null; vhost: string; piped: boolean; conditional: boolean; definedIn: string }
export interface FileCheck { path: string; state: 'readable' | 'noread' | 'missing' | 'unknown'; size?: number | null; mtime?: number | null; owner: string; mode: string }
export interface Discovery {
  os: string; sshUser: string; sshGroups: string; tzOffsetMin?: number | null; serverKind?: ServerKind | null; version: string; binary: string; mpm: string;
  serviceManager: string; serviceName: string; serviceState: string; configRoot: string; mainConfig: string; activeFiles: string[]; inactiveFiles: string[];
  activeListMethod: string; vhosts: { id: string; name: string; port?: number | null; aliases: string[]; definedIn: string }[]; logs: DiscoveredLog[];
  logFormats: Record<string, string>; statusModuleLoaded?: boolean | null; statusLocation?: string | null; statusLocationFile: string; statusAccessRules: string[];
  extendedStatus?: string | null; maxRequestWorkers?: number | null; maxWorkersSource: string; listeningPorts: number[]; fileChecks: FileCheck[];
  rotation: string[]; vhostDump: string[]; notes: string[]; errors: string[]; suggested?: MonitorConfig | null;
}
export interface SourceTest { sourceId: string; label: string; path: string; role: string; state: string; size?: number | null; mtime?: number | null; sampleLines: number; parsed: number; rejected: number; rejectExamples: string[]; firstTs?: number | null; lastTs?: number | null; hasDuration: boolean; hasVhost: boolean; forwardedHeader?: string | null; message: string }
export interface ProbeResult { ok: boolean; kind: string; httpCode?: number | null; timeMs?: number | null; detail: string }
export interface ModStatus { busyWorkers?: number | null; idleWorkers?: number | null; totalAccesses?: number | null; totalKbytes?: number | null; uptimeSecs?: number | null; reqPerSec?: number | null; bytesPerSec?: number | null; scoreboard: Record<string, number>; scoreboardSlots: number; maxWorkers?: number | null; utilization?: number | null }
export interface TcpStats { total: number; byState: Record<string, number>; topRemotes: [string, number][]; truncated: boolean }
export interface SystemStats { load1: number; cpuCount: number; cpuPercent?: number | null; memUsedPercent?: number | null; swapUsedPercent?: number | null }
export interface HealthSample {
  ts: number; sshOk: boolean; serviceActive?: boolean | null; serviceDetail: string; probe?: ProbeResult | null; externalProbe?: ProbeResult | null;
  status?: ModStatus | null; statusError?: string | null; processes?: { count: number; cpuPercent: number; rssKb: number } | null; tcp?: TcpStats | null; tcpError?: string | null; system?: SystemStats | null;
}
export interface ConfigTest { ok: boolean; tzOffsetMin?: number | null; sources: SourceTest[]; health?: HealthSample | null; messages: string[] }

export type SourceStatus = 'pending' | 'ok' | 'lagging' | 'missing' | 'permission_denied' | 'error';
export interface SourceState {
  sourceId: string; label: string; path: string; role: string; status: SourceStatus; inode?: string | null; size: number; offset: number; mtime: number;
  lastReadAt?: number | null; lastError?: string | null; lastErrorAt?: number | null; lastParseError?: string | null; bytesIngested: number; recordsParsed: number;
  recordsRejected: number; rotations: number; truncations: number; skippedBytes: number; backlogBytes: number; lastRecordTs?: number | null;
}
export interface MonitorStatus {
  monitorId: string; profileId: string; name: string; running: boolean; state: string; startedAt?: number | null; lastCycleAt?: number | null; lastError?: string | null;
  sshConnected: boolean; sources: SourceState[]; cycles: number; cycleMs: number; recordsTotal: number; rejectedTotal: number; lateRecords: number; ringSize: number;
  ringCapacity: number; ringOldest?: number | null; dataThrough?: number | null; tzOffsetMin?: number | null; clockSkewSecs: number; health?: HealthSample | null; activeAlerts: number; stale: boolean;
}
export interface TopIp { ip: string; requests: number; e4: number; e5: number; nf: number; share: number }
export interface TopPath { path: string; requests: number; e4: number; e5: number }
export interface Point { ts: number; requests: number; s2: number; s3: number; s4: number; s5: number; errorLines: number; peakRps: number; partial: boolean; avgMs?: number | null }
export interface Summary {
  from: number; to: number; requests: number; status: number[]; errorRate?: number | null; clientErrorRate?: number | null; rps: number; rpm: number; peakRps: number;
  bytes: number; uniqueIps: number; uniqueIpsCapped: boolean; duration?: { count: number; avgMs: number; p50Ms: number; p95Ms: number; maxMs: number } | null;
  topIps: TopIp[]; topPaths: TopPath[]; topErrorPaths: TopPath[]; uaFamilies: [string, number][]; methods: [string, number][]; errorLines: number;
  errorCategories: [string, number][]; supplementary: number; duplicates: number; partialMinutes: number; minutesWithData: number; series: Point[]; listsTruncated: boolean;
}
export interface AccessRecord {
  ts: number; tzOffsetMin: number; client?: string | null; peer?: string | null; forwardedUsed: boolean; method?: string | null; path?: string | null; query?: string | null;
  protocol?: string | null; status?: number | null; bytes?: number | null; referer?: string | null; userAgent?: string | null; durationUs?: number | null; vhost?: string | null;
  sourceId: string;
}
export interface ErrorEntry { ts: number; level: string; module?: string | null; client?: string | null; category: string; message: string; sourceId: string; vhost: string }
export interface Alert { id: string; monitorId: string; rule: string; severity: 'warning' | 'critical'; title: string; message: string; firstTs: number; lastTs: number; resolvedTs?: number | null; acknowledged: boolean; acknowledgedTs?: number | null }
export interface HistoryEvent { ts: number; kind: string; source?: string | null; detail: string }
export interface LiveView { status: MonitorStatus; summary: Summary; health: HealthSample[]; errors: ErrorEntry[]; alerts: Alert[]; events: HistoryEvent[]; serverNow: number; windowSecs: number }
export interface RecordFilter { ip?: string; cidr?: string; from?: number; to?: number; method?: string; path?: string; status?: string; vhost?: string; source?: string; userAgent?: string }
export interface IpLabel { label: string; evidence: string }
export interface IpRow { ip: string; requests: number; rpm: number; firstSeen: number; lastSeen: number; status: number[]; notFound: number; authFailures: number; distinctPaths: number; max10s: number; share: number; topUa: string; labels: IpLabel[] }
export interface IpInvestigation { rows: IpRow[]; matchedRecords: number; scannedRecords: number; ringOldest?: number | null; ringNewest?: number | null; ringCapacity: number; truncated: boolean }
export interface IpDetail { row?: IpRow | null; timeline: [number, number, number, number][]; topPaths: [string, number][]; userAgents: [string, number][]; methods: [string, number][]; recent: AccessRecord[] }
export interface Finding { code: string; title: string; severity: 'info' | 'warning' | 'critical'; confidence: 'low' | 'medium' | 'high'; evidence: string[] }
export interface Diagnosis { generatedAt: number; state: string; headline: string; findings: Finding[]; missingSignals: string[]; signals: [string, string][] }
export interface HistoryResult { summary: Summary; gaps: { from: number; to: number }[]; health: HealthSample[]; events: HistoryEvent[]; alerts: Alert[]; first?: number | null; last?: number | null; minutesRecorded: number }

export const webApi = {
  templates: () => call<Template[]>('webmon_templates'),
  configs: (profileId?: string) => call<MonitorConfig[]>('webmon_configs', { profileId: profileId ?? null }),
  newConfig: (profileId: string, template: string) => call<MonitorConfig>('webmon_new_config', { profileId, template }),
  saveConfig: (config: MonitorConfig) => call<MonitorConfig>('webmon_save_config', { config }),
  deleteConfig: (monitorId: string, deleteHistory: boolean) => call<void>('webmon_delete_config', { monitorId, deleteHistory }),
  discover: (sessionId: string, useSudo: boolean, useStoredPasswordForSudo: boolean) => call<Discovery>('webmon_discover', { sessionId, useSudo, useStoredPasswordForSudo }),
  testConfig: (sessionId: string, config: MonitorConfig) => call<ConfigTest>('webmon_test_config', { sessionId, config }),
  start: (monitorId: string) => call<MonitorStatus>('webmon_start', { monitorId }),
  stop: (monitorId: string) => call<boolean>('webmon_stop', { monitorId }),
  statuses: () => call<MonitorStatus[]>('webmon_statuses'),
  live: (monitorId: string, windowSecs: number, vhost?: string) => call<LiveView>('webmon_live', { monitorId, windowSecs, vhost: vhost || null }),
  investigate: (monitorId: string, filter: RecordFilter, limit = 500) => call<IpInvestigation>('webmon_investigate', { monitorId, filter, limit }),
  ipDetail: (monitorId: string, ip: string, filter: RecordFilter) => call<IpDetail>('webmon_ip_detail', { monitorId, ip, filter }),
  requests: (monitorId: string, filter: RecordFilter, limit = 500) => call<{ records: AccessRecord[]; matched: number; scanned: number; ringOldest?: number | null }>('webmon_requests', { monitorId, filter, limit }),
  diagnose: (monitorId: string) => call<Diagnosis>('webmon_diagnose', { monitorId }),
  history: (monitorId: string, from: number, to: number, vhost?: string) => call<HistoryResult>('webmon_history', { monitorId, from, to, vhost: vhost || null }),
  alerts: (monitorId: string) => call<Alert[]>('webmon_alerts', { monitorId }),
  ackAlert: (monitorId: string, alertId: string) => call<void>('webmon_ack_alert', { monitorId, alertId }),
  usage: (monitorId: string) => call<{ bytes: number; files: number; oldestDay?: string | null }>('webmon_usage', { monitorId }),
  exportCsv: (monitorId: string, request: { kind: 'requests' | 'ips' | 'history' | 'alerts'; filter?: RecordFilter; from?: number; to?: number; vhost?: string }) =>
    call<string | null>('webmon_export_csv', { monitorId, request: { filter: {}, ...request } }),
};

/** Strips empty filter fields (the backend treats empty strings as "not set" too). */
export function cleanFilter(f: RecordFilter): RecordFilter {
  const out: RecordFilter = {};
  for (const [k, v] of Object.entries(f)) if (v !== undefined && v !== null && v !== '') (out as any)[k] = v;
  return out;
}

export const pct = (v?: number | null, digits = 1) => (v == null ? '—' : `${(v * 100).toFixed(digits)}%`);
export const fmtTime = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '—');
export const fmtClock = (t?: number | null) => (t ? new Date(t * 1000).toLocaleTimeString() : '—');
export const STATE_LABEL: Record<string, string> = {
  starting: 'Starting', running: 'Running', waiting_for_ssh: 'Paused — SSH disconnected', stopped: 'Stopped',
};
export const SOURCE_LABEL: Record<SourceStatus, string> = {
  pending: 'Pending', ok: 'OK', lagging: 'Catching up', missing: 'Missing', permission_denied: 'Permission denied', error: 'Error',
};
export const DIAG_LABEL: Record<string, string> = {
  healthy: 'Healthy', degraded: 'Degraded', insufficient_evidence: 'Insufficient evidence', ssh_unreachable: 'SSH unreachable',
  apache_stopped: 'Web server stopped', apache_running_http_timeout: 'Running, but HTTP times out', ssh_reachable_web_unreachable: 'SSH reachable, web unreachable',
  high_worker_utilization: 'High worker utilization', high_connection_pressure: 'High connection pressure', elevated_server_errors: 'Elevated server errors',
  potential_backend_bottleneck: 'Potential backend bottleneck',
};
