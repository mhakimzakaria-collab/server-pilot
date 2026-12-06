// Typed wrappers around the native Tauri commands. The renderer only holds opaque ids; secrets are
// passed once to the backend (which stores them in Windows Credential Manager) and never read back.
import { invoke } from '@tauri-apps/api/core';

export interface AppError { code: string; message: string; details?: any }

export function toAppError(e: unknown): AppError {
  if (e && typeof e === 'object' && 'code' in e && 'message' in e) return e as AppError;
  return { code: 'unknown', message: typeof e === 'string' ? e : String(e) };
}

export async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw toAppError(e);
  }
}

export type Environment = 'production' | 'staging' | 'development' | 'test';
export interface ServerProfile {
  id: string; name: string; host: string; port: number; username: string;
  authMethod: 'password' | 'private_key'; privateKeyPath?: string | null; environment: Environment; notes: string;
}
export interface SessionInfo { sessionId: string; profileId: string; host: string; port: number; username: string; environment: Environment; connectedAt: number }
export interface PendingTrust { requestId: string; host: string; port: number; algorithm: string; fingerprintSha256: string }
export interface PinnedHost { hostId: string; algorithm: string; fingerprintSha256: string }
export interface FileEntry { name: string; path: string; kind: 'dir' | 'file' | 'symlink' | 'other'; size: number; modified?: number | null; permissions?: number | null }
export interface TransferProgress {
  transferId: string; direction: 'upload' | 'download'; name: string; source: string; destination: string;
  transferred: number; total: number; state: 'queued' | 'running' | 'verifying' | 'completed' | 'failed' | 'cancelled';
  message: string; sha256?: string | null; verification: string; errorCode?: string;
}
export interface TreePlan { dirs: string[]; files: { path: string; relDir: string; name: string; size: number }[]; totalBytes: number; skipped: string[] }
export interface ExecOutput { stdout: string; stderr: string; exitCode?: number | null; truncated: boolean }
export interface Dashboard {
  hostname: string; os: string; kernel: string; arch: string; uptimeSeconds: number; loadAverage: [number, number, number];
  cpuCount: number; cpuPercent?: number | null; memTotalKb: number; memUsedKb: number; memAvailableKb: number; swapTotalKb: number; swapUsedKb: number;
  disks: { filesystem: string; mount: string; totalKb: number; usedKb: number; availableKb: number; percent: number }[];
  interfaces: { name: string; rxBytes: number; txBytes: number; addresses: string[] }[];
  processTotal: number; processRunning: number; processSleeping: number; processZombie: number;
  topProcesses: { pid: string; user: string; cpu: string; mem: string; command: string }[]; collectedAt: number;
}
export interface MetricSample {
  ts: number; cpuPercent?: number | null; memPercent?: number | null; memUsedKb: number; memTotalKb: number; swapPercent?: number | null;
  load1: number; load5: number; load15: number; rootDiskPercent?: number | null; maxDiskPercent?: number | null;
  rxTotal: number; txTotal: number; rxBps?: number | null; txBps?: number | null;
}
export interface MetricHistory { samples: MetricSample[]; first?: number | null; last?: number | null; total: number; rawInWindow: number }
export interface ServiceRow { name: string; load: string; active: string; sub: string; enabled: string; description: string }
export interface ServiceList { manager: 'systemd' | 'sysv' | 'none'; services: ServiceRow[] }
export interface CronLine { index: number; raw: string; kind: string; schedule: string; command: string; description: string; user?: string }
export type SudoMode = 'none' | 'nopasswd' | 'password';
export interface CronContext { owner: string | null; sudo: SudoMode }
export interface CronView { sshUser: string; owner: string; mechanism: string; lines: CronLine[]; contentHash: string; available: boolean; empty: boolean; lineCount: number; jobCount: number }
export interface SystemCron { files: { path: string; readable: boolean; error?: string | null; lines: CronLine[] }[]; periodic: [string, string[]][] }
export interface CronBackup { id: string; createdMs: number; size: number; lines: number }
export type CronEdit =
  | { op: 'add'; line: string }
  | { op: 'update'; index: number; original: string; line: string }
  | { op: 'delete'; index: number; original: string }
  | { op: 'toggle'; index: number; original: string };
export interface LogSource { path: string; size: number; modified?: number | null; kind: 'file' | 'journal' }
export interface LogQuery { path: string; lines: number; offsetFromEnd: number; search?: string; ignoreCase: boolean; unit?: string }
export interface LogLine { n?: number | null; text: string }
export interface LogChunk { lines: LogLine[]; truncated: boolean; error?: string | null }
export interface LogExportScope { path: string; mode: 'search' | 'tail'; search?: string; ignoreCase: boolean; lines: number; unit?: string }
export interface DatabaseProfile {
  id: string; name: string; serverProfileId?: string | null; dbHost: string; dbPort: number; dbUser: string; defaultDatabase?: string | null; readOnly: boolean;
}
export type SqlRisk = 'read' | 'modify' | 'destructive';
export interface SqlAssessment { risk: SqlRisk; unrestricted: boolean; implicitCommit: boolean; statement: string }
export interface DbState { connectionId: string; profileReadOnly: boolean; writeMode: boolean; inTransaction: boolean; serverEnforcedReadOnly: boolean; serverVersion: string; pendingStatements: number }
export interface ColumnMeta { name: string; columnType: string; nullable: boolean; key: string; default?: string | null; extra: string; autoIncrement: boolean }
export interface TableMeta { database: string; table: string; columns: ColumnMeta[]; keyColumns: string[]; keyKind?: string | null; editDisabledReason?: string | null }
export type RowChange =
  | { op: 'insert'; values: Record<string, unknown> }
  | { op: 'update'; key: Record<string, unknown>; set: Record<string, unknown> }
  | { op: 'delete'; key: Record<string, unknown> };
export interface QueryResult { columns: string[]; rows: unknown[][]; affectedRows: number; truncated: boolean; elapsedMs: number; risk: SqlRisk }
export interface AppSettings { aiEnabled: boolean; verifyTransfers: boolean; saveQueryHistory: boolean; theme: 'light' | 'dark' | 'system' }
export type ProviderKind = 'openai' | 'anthropic' | 'gemini' | 'openai_compatible' | 'ollama';
export interface ProviderConfig { id: string; name: string; kind: ProviderKind; endpoint?: string | null; model: string; enabled: boolean; maxTokens: number; timeoutSecs: number; temperature?: number | null }
export interface ProvidersView { enabled: boolean; providers: ProviderConfig[]; active?: string | null; keys: Record<string, boolean> }
export interface ConversationMessage { role: 'user' | 'assistant'; content: string; providerId?: string | null; providerName?: string | null; model?: string | null; ts: number }
export interface Conversation { id: string; title: string; updated: number; messages: ConversationMessage[] }
export interface AuditRecord { timestamp: number; action: string; target: string; outcome: string; detail: string }
export interface AppInfo { displayName: string; version: string; gitCommit: string; buildTimestamp: number; channel: string; platform: string; arch: string; identifier: string; dataDir: string; activeTransfers: number; openTerminals: number }
export interface AuditFilter { from?: number; to?: number; action?: string; target?: string; outcome?: string; keyword?: string }
export interface ChatMessage { role: 'user' | 'assistant'; content: string }
export interface AiReply { text: string; suggestions: { language: 'sh' | 'sql'; code: string }[]; stopReason: string; providerId: string; providerName: string; model: string; inputTokens: number; outputTokens: number }
export interface Assessment { risk: 'read' | 'modify' | 'protected'; requiresApproval: boolean; reason: string }

export const api = {
  listProfiles: () => call<ServerProfile[]>('list_profiles'),
  saveProfile: (profile: ServerProfile, password?: string, keyPassphrase?: string, sudoPassword?: string) =>
    call<ServerProfile>('save_profile', { profile, password: password || null, keyPassphrase: keyPassphrase || null, sudoPassword: sudoPassword || null }),
  deleteProfile: (profileId: string) => call<void>('delete_profile', { profileId }),
  credentialStatus: (profileId: string) => call<{ password: boolean; keyPassphrase: boolean; sudoPassword: boolean }>('credential_status', { profileId }),
  forgetCredential: (ownerId: string, kind: string) => call<void>('forget_credential', { ownerId, kind }),

  approveTrust: (requestId: string) => call<PinnedHost>('approve_pending_host_trust', { requestId }),
  cancelTrust: (requestId: string) => call<void>('cancel_pending_host_trust', { requestId }),
  knownHosts: () => call<PinnedHost[]>('list_known_hosts'),
  forgetKnownHost: (host: string, port: number, fingerprint: string) => call<void>('forget_known_host', { host, port, fingerprint }),

  connect: (profileId: string) => call<SessionInfo>('connect_profile', { profileId }),
  disconnect: (sessionId: string) => call<void>('disconnect_session', { sessionId }),
  sessions: () => call<SessionInfo[]>('list_sessions'),

  openTerminal: (sessionId: string, columns: number, rows: number) => call<string>('open_ssh_terminal', { sessionId, columns, rows }),
  writeTerminal: (terminalId: string, data: string) => call<void>('write_ssh_terminal', { terminalId, data }),
  resizeTerminal: (terminalId: string, columns: number, rows: number) => call<void>('resize_ssh_terminal', { terminalId, columns, rows }),
  closeTerminal: (terminalId: string) => call<void>('close_ssh_terminal', { terminalId }),

  sftpHome: (sessionId: string) => call<string>('sftp_home', { sessionId }),
  sftpList: (sessionId: string, path: string) => call<FileEntry[]>('sftp_list', { sessionId, path }),
  sftpMkdir: (sessionId: string, parent: string, name: string) => call<string>('sftp_mkdir', { sessionId, parent, name }),
  sftpRename: (sessionId: string, path: string, newName: string) => call<string>('sftp_rename', { sessionId, path, newName }),
  sftpDelete: (sessionId: string, path: string, recursive: boolean) => call<number>('sftp_delete', { sessionId, path, recursive, confirmed: true }),
  sftpChmod: (sessionId: string, path: string, mode: number) => call<void>('sftp_chmod', { sessionId, path, mode }),
  transferConflicts: (sessionId: string, direction: string, sources: string[], destination: string) =>
    call<string[]>('transfer_conflicts', { sessionId, direction, sources, destination }),
  startTransfer: (sessionId: string, direction: 'upload' | 'download', source: string, destination: string, overwrite: boolean) =>
    call<string>('start_transfer', { sessionId, direction, source, destination, overwrite }),
  localTree: (path: string) => call<TreePlan>('local_tree', { path }),
  remoteTree: (sessionId: string, path: string) => call<TreePlan>('remote_tree', { sessionId, path }),
  prepareFolderTransfer: (sessionId: string, direction: 'upload' | 'download', base: string, relDirs: string[]) =>
    call<void>('prepare_folder_transfer', { sessionId, direction, base, relDirs }),
  cancelTransfer: (transferId: string) => call<void>('cancel_transfer', { transferId }),
  localList: (path: string) => call<FileEntry[]>('local_list', { path }),
  localHome: () => call<string>('local_home'),

  dashboard: (sessionId: string) => call<{ dashboard: Dashboard; sample: MetricSample }>('server_dashboard', { sessionId }),
  metricsStart: (sessionId: string, intervalSecs: number) => call<void>('metrics_start', { sessionId, intervalSecs }),
  metricsStop: (sessionId: string) => call<void>('metrics_stop', { sessionId }),
  metricsStatus: (sessionId: string) => call<number | null>('metrics_status', { sessionId }),
  metricsHistory: (sessionId: string, from: number, to: number, maxPoints = 600) => call<MetricHistory>('metrics_history', { sessionId, from, to, maxPoints }),
  exportSnapshotCsv: (sessionId: string) => call<string | null>('export_metrics_snapshot_csv', { sessionId }),
  exportHistoryCsv: (sessionId: string, from: number, to: number) => call<string | null>('export_metrics_history_csv', { sessionId, from, to }),
  saveExport: (defaultName: string, kind: 'pdf' | 'csv' | 'txt', payload: { base64?: string; text?: string }) =>
    call<string | null>('save_export', { defaultName, kind, base64: payload.base64 ?? null, text: payload.text ?? null }),
  services: (sessionId: string) => call<ServiceList>('list_services', { sessionId }),
  serviceStatus: (sessionId: string, manager: string, name: string) => call<ExecOutput>('service_status', { sessionId, manager, name }),
  serviceAction: (sessionId: string, manager: string, name: string, action: string, elevation: 'none' | 'sudo', useStoredPasswordForSudo: boolean) =>
    call<ExecOutput>('service_action', { sessionId, manager, name, action, elevation, useStoredPasswordForSudo, confirmed: true }),
  cronView: (sessionId: string, context: CronContext) => call<CronView>('cron_view', { sessionId, context }),
  cronEdit: (sessionId: string, context: CronContext, expectedHash: string, edit: CronEdit, privilegedWrite: boolean) =>
    call<{ backupPath: string; view: CronView }>('cron_edit', { sessionId, context, expectedHash, edit, confirmed: true, privilegedWrite }),
  cronRestore: (sessionId: string, context: CronContext, expectedHash: string, backupId: string, privilegedWrite: boolean) =>
    call<{ backupPath: string; view: CronView }>('cron_restore', { sessionId, context, expectedHash, backupId, confirmed: true, privilegedWrite }),
  cronBackups: (sessionId: string, context: CronContext) => call<CronBackup[]>('cron_backups', { sessionId, context }),
  cronSystem: (sessionId: string) => call<SystemCron>('cron_system', { sessionId }),
  cronExport: (sessionId: string, context: CronContext) => call<string | null>('cron_export', { sessionId, context }),
  listLogs: (sessionId: string) => call<LogSource[]>('list_logs', { sessionId }),
  readLog: (sessionId: string, query: LogQuery) => call<LogChunk>('read_log', { sessionId, query }),
  startFollow: (sessionId: string, path: string) => call<string>('start_log_follow', { sessionId, path }),
  stopFollow: (followId: string) => call<void>('stop_log_follow', { followId }),
  exportLogLines: (source: string, scope: 'loaded' | 'filtered', lines: LogLine[], multiline: boolean) =>
    call<string | null>('export_log_lines', { source, scope, lines: lines.map(l => ({ n: l.n ?? null, text: l.text })), multiline }),
  exportLogServer: (sessionId: string, scope: LogExportScope, multiline: boolean) =>
    call<{ path?: string | null; lines: number; entries: number; truncated: boolean }>('export_log_server', { sessionId, scope, multiline }),
  assess: (input: string) => call<Assessment>('assess_operation', { input }),
  runApproved: (sessionId: string, command: string) => call<ExecOutput>('run_approved_command', { sessionId, command, approved: true }),

  dbProfiles: () => call<DatabaseProfile[]>('list_db_profiles'),
  saveDbProfile: (profile: DatabaseProfile, password?: string) => call<DatabaseProfile>('save_db_profile', { profile, password: password || null }),
  deleteDbProfile: (profileId: string) => call<void>('delete_db_profile', { profileId }),
  dbCredentialStatus: (profileId: string) => call<boolean>('db_credential_status', { profileId }),
  dbConnect: (profileId: string, sessionId?: string) => call<string>('db_connect', { profileId, sessionId: sessionId ?? null }),
  dbDisconnect: (connectionId: string) => call<void>('db_disconnect', { connectionId }),
  dbDatabases: (connectionId: string) => call<string[]>('db_databases', { connectionId }),
  dbTables: (connectionId: string, database: string) => call<QueryResult>('db_tables', { connectionId, database }),
  dbSchema: (connectionId: string, database: string, table: string) =>
    call<{ columns: QueryResult; createStatement: string }>('db_schema', { connectionId, database, table }),
  dbBrowse: (connectionId: string, database: string, table: string, limit: number, offset: number) =>
    call<QueryResult>('db_browse', { connectionId, database, table, limit, offset }),
  classifySql: (sql: string) => call<SqlAssessment>('classify_sql', { sql }),
  dbQuery: (connectionId: string, sql: string, confirmed: boolean, allowUnrestricted = false) =>
    call<{ result: QueryResult; state: DbState }>('db_query', { connectionId, sql, confirmed, allowUnrestricted }),
  dbState: (connectionId: string) => call<DbState>('db_state', { connectionId }),
  dbSetWriteMode: (connectionId: string, enabled: boolean) => call<DbState>('db_set_write_mode', { connectionId, enabled, confirmed: true }),
  dbTransaction: (connectionId: string, action: 'begin' | 'commit' | 'rollback') => call<DbState>('db_transaction', { connectionId, action }),
  dbTableMeta: (connectionId: string, database: string, table: string) => call<TableMeta>('db_table_meta', { connectionId, database, table }),
  dbApplyChanges: (connectionId: string, database: string, table: string, changes: RowChange[]) =>
    call<{ results: { statement: string; affectedRows: number; lastInsertId?: number | null }[]; state: DbState }>('db_apply_changes', { connectionId, database, table, changes, confirmed: true }),
  dbPreviewRow: (connectionId: string, database: string, table: string, key: Record<string, unknown>) => call<QueryResult>('db_preview_row', { connectionId, database, table, key }),
  dbHistory: (profileId: string) => call<{ timestamp: number; profileId: string; query: string }[]>('db_history', { profileId }),
  dbClearHistory: () => call<void>('db_clear_history'),
  exportTableCsv: (columns: string[], rows: unknown[][], defaultName: string) => call<string | null>('export_table_csv', { columns, rows, defaultName }),

  settings: () => call<AppSettings>('get_settings'),
  saveSettings: (settings: AppSettings) => call<void>('save_settings', { settings }),
  aiProviders: () => call<ProvidersView>('ai_providers'),
  aiSaveProvider: (provider: ProviderConfig, apiKey?: string) => call<ProviderConfig>('ai_save_provider', { provider, apiKey: apiKey || null }),
  aiDeleteProvider: (providerId: string) => call<void>('ai_delete_provider', { providerId }),
  aiSetActive: (providerId: string) => call<void>('ai_set_active_provider', { providerId }),
  aiTestProvider: (providerId: string) => call<string[]>('ai_test_provider', { providerId }),
  aiPreview: (providerId: string, message: string, context: { label: string; content: string }[]) =>
    call<{ providerName: string; kind: ProviderKind; model: string; endpoint: string; content: string }>('ai_preview', { providerId, message, context }),
  aiChat: (providerId: string, history: ChatMessage[], context: { label: string; content: string }[]) => call<AiReply>('ai_chat', { providerId, history, context }),
  aiConversations: () => call<Conversation[]>('ai_conversations'),
  aiSaveConversation: (conversation: Conversation) => call<Conversation>('ai_save_conversation', { conversation }),
  aiDeleteConversation: (conversationId: string) => call<void>('ai_delete_conversation', { conversationId }),
  audit: (limit: number) => call<AuditRecord[]>('audit_log', { limit }),
  auditQuery: (filter: AuditFilter, offset: number, limit: number) => call<{ records: AuditRecord[]; total: number; actions: string[] }>('audit_query', { filter, offset, limit }),
  auditExportCsv: (filter: AuditFilter) => call<string | null>('audit_export_csv', { filter }),
  appInfo: () => call<AppInfo>('app_info'),
  diagInfo: () => call<{ logDir: string; files: { name: string; size: number }[]; previousSession: { outcome: string; detail?: string | null } }>('diag_info'),
  diagOpenFolder: () => call<void>('diag_open_folder'),
  diagExportBundle: () => call<string | null>('diag_export_bundle'),
};

export function formatBytes(n: number): string {
  if (!Number.isFinite(n)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

export function formatDate(secs?: number | null): string {
  if (!secs) return '';
  return new Date(secs * 1000).toLocaleString();
}

export function formatMode(mode?: number | null): string {
  if (mode == null) return '';
  const bits = ['---', '--x', '-w-', '-wx', 'r--', 'r-x', 'rw-', 'rwx'];
  return [6, 3, 0].map(s => bits[(mode >> s) & 7]).join('');
}

export function formatUptime(s: number): string {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
}
