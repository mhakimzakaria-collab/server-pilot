import { useCallback, useEffect, useState } from 'react';
import { api, formatBytes, formatDate, type AppError, type AppInfo, type AppSettings, type PinnedHost } from '../api';
import { theme, useTheme, type ThemePref } from '../theme';
import { BRAND } from '../brand.generated';
import { ErrorBox, useConfirm, useToast } from '../components/ui';
import { AiProvidersPanel } from '../components/AiProviders';

export function SettingsPage() {
  const toast = useToast();
  const confirm = useConfirm();
  const [settings, setSettings] = useState<AppSettings>();
  const [hosts, setHosts] = useState<PinnedHost[]>([]);
  const [info, setInfo] = useState<AppInfo>();
  const [diag, setDiag] = useState<{ logDir: string; files: { name: string; size: number }[]; previousSession: { outcome: string; detail?: string | null } }>();
  const current = useTheme();
  const [error, setError] = useState<AppError>();

  const load = useCallback(async () => {
    try { setSettings(await api.settings()); setHosts(await api.knownHosts()); setInfo(await api.appInfo()); setDiag(await api.diagInfo()); } catch (e) { setError(e as AppError); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const save = async (next: AppSettings) => {
    setSettings(next);
    try { await api.saveSettings(next); toast('success', 'Settings saved'); } catch (e) { setError(e as AppError); }
  };
  const forget = async (h: PinnedHost) => {
    const idx = h.hostId.lastIndexOf(':');
    const host = h.hostId.slice(0, idx), port = Number(h.hostId.slice(idx + 1));
    const ok = await confirm({
      title: `Remove pinned key for ${h.hostId}?`, danger: true, confirmLabel: 'Remove pin',
      body: <><p>Only do this after confirming through a trusted channel that the server's key legitimately changed. The next connection will show the new fingerprint for review.</p><code>{h.algorithm} {h.fingerprintSha256}</code></>,
      typeToConfirm: host,
    });
    if (!ok) return;
    try { await api.forgetKnownHost(host, port, h.fingerprintSha256); toast('success', 'Pinned key removed'); load(); } catch (e) { toast('error', (e as AppError).message); }
  };

  if (!settings) return <section className="page"><ErrorBox error={error} /></section>;
  return (
    <section className="page settings">
      <h1>Settings</h1>
      <ErrorBox error={error} />
      <div className="panel">
        <h2>Appearance</h2>
        <div className="seg" role="radiogroup" aria-label="Theme">
          {(['light', 'dark', 'system'] as ThemePref[]).map(p => (
            <button key={p} role="radio" aria-checked={current.pref === p} className={current.pref === p ? 'selected' : ''}
              onClick={() => { theme.set(p); save({ ...settings, theme: p }); }}>{p === 'system' ? 'System' : p === 'light' ? 'Light' : 'Dark'}</button>
          ))}
        </div>
        <p className="muted">{current.pref === 'system' ? `Following Windows (currently ${current.resolved}).` : `Always ${current.resolved}.`} Switching themes never disconnects SSH sessions or terminals.</p>
      </div>
      <div className="panel">
        <h2>Security baseline (always on)</h2>
        <ul className="plain">
          <li>✔ Strict SSH host-key pinning; unknown keys need explicit approval, mismatches are refused.</li>
          <li>✔ Secrets stored only in Windows Credential Manager; never written to profile files or logs.</li>
          <li>✔ Destructive actions require confirmation; production targets require typed confirmation.</li>
          <li>✔ Modifying actions are recorded in the local audit log (redacted).</li>
        </ul>
      </div>
      <div className="panel">
        <h2>File transfers & queries</h2>
        <label className="check"><input type="checkbox" checked={settings.verifyTransfers} onChange={e => save({ ...settings, verifyTransfers: e.target.checked })} /> Verify every transfer with SHA-256 (recommended)</label>
        <label className="check"><input type="checkbox" checked={settings.saveQueryHistory} onChange={e => save({ ...settings, saveQueryHistory: e.target.checked })} /> Keep SQL query history (statements with credentials are never stored)</label>
      </div>
      <div className="panel">
        <h2>AI assistant</h2>
        <label className="check"><input type="checkbox" checked={settings.aiEnabled} onChange={e => save({ ...settings, aiEnabled: e.target.checked })} /> Enable AI assistant (sends only what you explicitly attach and review)</label>
        <AiProvidersPanel />
      </div>
      <div className="panel">
        <h2>Known hosts (pinned SSH keys)</h2>
        {hosts.length === 0 ? <p className="muted">No hosts pinned yet.</p> : (
          <table><thead><tr><th>Host</th><th>Algorithm</th><th>SHA-256 fingerprint</th><th /></tr></thead>
            <tbody>{hosts.map(h => <tr key={h.hostId}><td>{h.hostId}</td><td>{h.algorithm}</td><td className="mono">{h.fingerprintSha256}</td><td><button className="danger small" onClick={() => forget(h)}>Remove pin…</button></td></tr>)}</tbody></table>
        )}
      </div>
      <div className="panel">
        <h2>Diagnostics</h2>
        {diag && <>
          <p>Previous session: <strong className={diag.previousSession.outcome === 'clean' || diag.previousSession.outcome === 'first_run' ? 'ok' : 'warn'}>{({ clean: 'ended normally', first_run: 'first run', panic: 'ended after an internal error (Rust panic)', unexpected_termination: 'terminated unexpectedly (native crash or forced close)' } as Record<string, string>)[diag.previousSession.outcome] ?? diag.previousSession.outcome}</strong></p>
          {diag.previousSession.detail && <p className="muted mono">{diag.previousSession.detail}</p>}
          <p className="muted">Logs are redacted (no passwords, tokens, keys or SSH payloads), rotated at 2 MiB (5 files kept) and deleted after 14 days. Folder: <code>{diag.logDir}</code></p>
          <p className="muted">{diag.files.map(f => `${f.name} (${formatBytes(f.size)})`).join(' · ') || 'No log files yet.'}</p>
        </>}
        <div className="row">
          <button className="secondary" onClick={() => api.diagOpenFolder().catch(e => toast('error', (e as AppError).message))}>Open log folder</button>
          <button className="secondary" onClick={async () => { try { const p = await api.diagExportBundle(); if (p) toast('success', `Diagnostic bundle saved to ${p}`); } catch (e) { toast('error', (e as AppError).message); } }}>Export diagnostic bundle…</button>
        </div>
      </div>
      {info && (
        <div className="panel">
          <h2>About</h2>
          <dl className="about">
            <dt>Application</dt><dd>{info.displayName}</dd>
            <dt>Version</dt><dd>{info.version}</dd>
            <dt>Release channel</dt><dd><span className={`env ${info.channel === 'stable' ? 'env-test' : 'env-staging'}`}>{info.channel}</span></dd>
            <dt>Git commit</dt><dd className="mono">{info.gitCommit}</dd>
            <dt>Build time</dt><dd>{formatDate(info.buildTimestamp)}</dd>
            <dt>Platform</dt><dd>{info.platform} / {info.arch}</dd>
            <dt>Identifier</dt><dd className="mono">{info.identifier}</dd>
            <dt>Data folder</dt><dd className="mono">{info.dataDir}</dd>
            <dt>Publisher</dt><dd>{BRAND.publisher}</dd>
            <dt>Copyright</dt><dd>{BRAND.copyright}</dd>
          </dl>
        </div>
      )}
    </section>
  );
}
