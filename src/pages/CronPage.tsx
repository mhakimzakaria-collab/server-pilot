import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, formatDate, type AppError, type CronBackup, type CronContext, type CronEdit, type CronLine, type CronView, type SudoMode, type SystemCron } from '../api';
import { Empty, ErrorBox, Modal, Spinner, useConfirm, useToast } from '../components/ui';
import { DataTable, ExportMenu, ModeBadge, Skeleton, type Column } from '../components/DataTable';
import { useSessions } from '../state';
import { describeCron, validateCronLine } from '../domain/cron';
import { aiContext } from '../aiContext';

const PRESETS: [string, string][] = [
  ['Every 5 minutes', '*/5 * * * *'], ['Hourly', '0 * * * *'], ['Daily 02:00', '0 2 * * *'], ['Weekly (Sun 03:00)', '0 3 * * 0'], ['Monthly', '0 4 1 * *'], ['At boot', '@reboot'],
];
type OwnerChoice = 'self' | 'root' | 'custom';
type KindFilter = 'jobs' | 'enabled' | 'disabled' | 'all';

const PERMISSION_HELP: Record<string, string> = {
  sudo_password_required: 'sudo needs a password. Select "sudo with password" and store the sudo password in the profile editor (or rely on the stored SSH password).',
  sudo_password_missing: 'No sudo password is stored for this profile. Edit the profile and enter it (kept in Windows Credential Manager).',
  sudo_auth_failed: 'sudo rejected the stored password. Update it in the profile editor.',
  sudo_denied: 'The SSH user may not run crontab via sudo for this owner. A sudoers rule for /usr/bin/crontab is required.',
  sudo_missing: 'sudo is not installed on this server.',
  permission_denied: 'Reading another user\'s crontab requires privileges. Choose a sudo mode.',
};

export function CronPage() {
  const { active, activeProfile } = useSessions();
  const toast = useToast();
  const confirm = useConfirm();
  const [ownerChoice, setOwnerChoice] = useState<OwnerChoice>('self');
  const [customUser, setCustomUser] = useState('');
  const [sudo, setSudo] = useState<SudoMode>('password');
  const [view, setView] = useState<CronView>();
  const [error, setError] = useState<AppError>();
  const [loading, setLoading] = useState(false);
  const [unlocked, setUnlocked] = useState(false);
  const [tab, setTab] = useState<'user' | 'system'>('user');
  const [system, setSystem] = useState<SystemCron>();
  const [systemErr, setSystemErr] = useState<AppError>();
  const [search, setSearch] = useState('');
  const [scheduleFilter, setScheduleFilter] = useState('');
  const [kind, setKind] = useState<KindFilter>('jobs');
  const [raw, setRaw] = useState(false);
  const [editing, setEditing] = useState<{ line?: CronLine; schedule: string; command: string }>();
  const [backups, setBackups] = useState<CronBackup[]>();
  const sessionId = active?.sessionId;

  const ctx: CronContext = useMemo(() => {
    if (ownerChoice === 'self') return { owner: null, sudo: 'none' };
    return { owner: ownerChoice === 'root' ? 'root' : customUser.trim(), sudo };
  }, [ownerChoice, customUser, sudo]);
  const otherOwner = ctx.owner !== null;
  const production = activeProfile?.environment === 'production';
  const defaultReadOnly = otherOwner || production;
  const writable = !!view?.available && (!defaultReadOnly || unlocked);

  const load = useCallback(async () => {
    if (!sessionId) return;
    if (ownerChoice === 'custom' && !/^[a-z_][a-z0-9_.-]{0,31}\$?$/.test(customUser.trim())) { setError({ code: 'invalid_input', message: 'Enter a valid Linux user name.' }); return; }
    setLoading(true); setError(undefined); setView(undefined); setUnlocked(false);
    try { setView(await api.cronView(sessionId, ctx)); } catch (e) { setError(e as AppError); } finally { setLoading(false); }
  }, [sessionId, ctx, ownerChoice, customUser]);
  useEffect(() => { if (ownerChoice !== 'custom') load(); /* custom user loads on demand */ }, [sessionId, ownerChoice, sudo]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (tab !== 'system' || !sessionId || system) return;
    api.cronSystem(sessionId).then(setSystem).catch(e => setSystemErr(e as AppError));
  }, [tab, sessionId, system]);
  useEffect(() => { setSystem(undefined); setSystemErr(undefined); }, [sessionId]);

  const unlock = async () => {
    if (!view) return;
    const ok = await confirm({
      title: `Enable editing of ${view.owner}'s crontab?`, danger: true, confirmLabel: 'Enable editing',
      body: <><p>You are about to allow changes to the crontab of <strong>{view.owner}</strong> on <strong>{active?.host}</strong>{production ? ' (PRODUCTION)' : ''}, using <code>{view.mechanism}</code>.</p>
        <p>Every change is confirmed individually, checked against concurrent modification, and preceded by a local backup. Root's crontab is never replaced automatically.</p></>,
      typeToConfirm: view.owner,
    });
    if (ok) setUnlocked(true);
  };

  const apply = async (edit: CronEdit, summary: string) => {
    if (!sessionId || !view) return false;
    const ok = await confirm({
      title: `Change ${view.owner}'s crontab?`, confirmLabel: 'Apply', danger: edit.op === 'delete' || otherOwner,
      body: <><p>{summary}</p><p className="muted">Owner <strong>{view.owner}</strong> · {view.mechanism}. A local backup is saved first; if the crontab changed since it was loaded, nothing is written. All other {view.lineCount - 1} lines are kept byte-for-byte.</p></>,
      typeToConfirm: production || otherOwner ? 'apply' : undefined,
    });
    if (!ok) return false;
    try {
      const r = await api.cronEdit(sessionId, ctx, view.contentHash, edit, otherOwner);
      setView(r.view);
      toast('success', `Crontab of ${r.view.owner} updated (backup: ${r.backupPath})`);
      return true;
    } catch (e) {
      const err = e as AppError;
      toast('error', err.message);
      if (err.code === 'conflict') load();
      return false;
    }
  };

  const save = async () => {
    if (!editing) return;
    const line = `${editing.schedule.trim()} ${editing.command.trim()}`;
    const problem = validateCronLine(line);
    if (problem) { toast('error', problem); return; }
    const done = editing.line
      ? await apply({ op: 'update', index: editing.line.index, original: editing.line.raw, line }, `Change line ${editing.line.index + 1} to: ${line}`)
      : await apply({ op: 'add', line }, `Add entry: ${line}`);
    if (done) setEditing(undefined);
  };

  const openBackups = async () => { if (sessionId) try { setBackups(await api.cronBackups(sessionId, ctx)); } catch (e) { toast('error', (e as AppError).message); } };
  const restore = async (b: CronBackup) => {
    if (!sessionId || !view) return;
    const ok = await confirm({
      title: `Restore backup of ${view.owner}'s crontab?`, danger: true, confirmLabel: 'Restore',
      body: <p>Replaces the current crontab ({view.lineCount} lines) with the backup from {new Date(b.createdMs).toLocaleString()} ({b.lines} lines). The current content is backed up first.</p>,
      typeToConfirm: `restore ${view.owner}`,
    });
    if (!ok) return;
    try { const r = await api.cronRestore(sessionId, ctx, view.contentHash, b.id, otherOwner); setView(r.view); setBackups(undefined); toast('success', 'Backup restored'); }
    catch (e) { toast('error', (e as AppError).message); }
  };
  const exportRaw = async () => {
    if (!sessionId) return;
    try { const p = await api.cronExport(sessionId, ctx); if (p) toast('success', `Exported to ${p}`); } catch (e) { toast('error', (e as AppError).message); }
  };

  const lines = useMemo(() => {
    const q = search.toLowerCase(), sq = scheduleFilter.trim();
    return (view?.lines ?? []).filter(l => {
      if (kind === 'jobs' && l.kind !== 'job' && l.kind !== 'disabled_job' && l.kind !== 'invalid') return false;
      if (kind === 'enabled' && l.kind !== 'job') return false;
      if (kind === 'disabled' && l.kind !== 'disabled_job') return false;
      if (sq && !l.schedule.includes(sq)) return false;
      return !q || l.raw.toLowerCase().includes(q);
    });
  }, [view, search, scheduleFilter, kind]);

  const columns: Column<CronLine>[] = [
    { key: 'line', header: '#', width: 60, value: l => l.index + 1, className: 'num muted' },
    { key: 'schedule', header: 'Schedule', width: 130, value: l => l.schedule, render: l => <span className="mono">{l.schedule || '—'}</span> },
    { key: 'when', header: 'When', width: 190, value: l => l.description },
    { key: 'command', header: 'Command / line', value: l => (l.kind === 'job' || l.kind === 'disabled_job' ? l.command : l.raw), render: l => <span className={`mono ${l.kind === 'invalid' ? 'crit' : l.kind === 'comment' || l.kind === 'env' ? 'muted' : ''}`}>{l.kind === 'job' || l.kind === 'disabled_job' ? l.command : l.raw}</span> },
    { key: 'state', header: 'State', width: 100, value: l => l.kind, render: l => l.kind === 'job' ? <span className="ok">● enabled</span> : l.kind === 'disabled_job' ? <span className="muted">○ disabled</span> : <span className="muted">{l.kind}</span> },
    { key: 'actions', header: '', width: 230, sortable: false, render: l => (
      <div className="actions-cell">
        {(l.kind === 'job' || l.kind === 'disabled_job') && <button className="secondary small" onClick={() => aiContext.add('cron', `cron job (${view?.owner}) line ${l.index + 1}`, l.raw)}>Attach to AI</button>}
        {writable && (l.kind === 'job' || l.kind === 'disabled_job') && <>
          <button className="secondary small" onClick={() => setEditing({ line: l, schedule: l.schedule, command: l.command })}>Edit</button>
          <button className="secondary small" onClick={() => apply({ op: 'toggle', index: l.index, original: l.raw }, `${l.kind === 'job' ? 'Disable' : 'Enable'} line ${l.index + 1}: ${l.raw}`)}>{l.kind === 'job' ? 'Disable' : 'Enable'}</button>
          <button className="danger small" onClick={() => apply({ op: 'delete', index: l.index, original: l.raw }, `Delete line ${l.index + 1}: ${l.raw}`)}>Delete</button>
        </>}
      </div>
    ) },
  ];

  if (!active) return <section className="page"><Empty title="No active SSH session">Connect to a server to manage cron.</Empty></section>;
  return (
    <section className="page cron-page">
      <div className="page-head">
        <div><h1>Cron</h1><p className="sub">User crontabs (crontab -l / -u) and system cron files are shown separately.</p></div>
        <div className="seg"><button className={tab === 'user' ? 'selected' : ''} onClick={() => setTab('user')}>User crontab</button><button className={tab === 'system' ? 'selected' : ''} onClick={() => setTab('system')}>System cron (/etc)</button></div>
      </div>

      {tab === 'user' && <>
        <div className="panel ctx-bar">
          <label className="field">Crontab owner
            <select value={ownerChoice} onChange={e => setOwnerChoice(e.target.value as OwnerChoice)} aria-label="Crontab owner">
              <option value="self">Current SSH user ({active.username})</option>
              <option value="root">root (via sudo)</option>
              <option value="custom">Other Linux user (via sudo)…</option>
            </select>
          </label>
          {ownerChoice === 'custom' && <label className="field">User name<input value={customUser} onChange={e => setCustomUser(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') load(); }} placeholder="e.g. apache" /></label>}
          {ownerChoice !== 'self' && (
            <label className="field">Privilege mechanism
              <select value={sudo} onChange={e => setSudo(e.target.value as SudoMode)} aria-label="Privilege mechanism">
                <option value="password">sudo with password (from Credential Manager)</option>
                <option value="nopasswd">sudo -n (passwordless rule only)</option>
              </select>
            </label>
          )}
          <button className="secondary" onClick={load} disabled={loading}>{loading ? <Spinner /> : ownerChoice === 'custom' ? 'Load' : 'Reload'}</button>
          <dl className="identity">
            <dt>SSH login</dt><dd>{active.username}@{active.host}</dd>
            <dt>Cron owner</dt><dd><strong className="owner">{view?.owner ?? (ctx.owner ?? active.username)}</strong></dd>
            <dt>Mechanism</dt><dd className="mono">{view?.mechanism ?? (otherOwner ? `sudo crontab -u ${ctx.owner}` : 'crontab -l')}</dd>
            <dt>Permission</dt><dd>{error ? <span className="crit">✕ {error.code}</span> : view ? <span className="ok">✓ readable</span> : '…'}</dd>
            <dt>Mode</dt><dd><ModeBadge writable={writable} />{defaultReadOnly && !unlocked && view?.available && <button className="link" onClick={unlock}>Unlock editing…</button>}</dd>
          </dl>
        </div>
        {error && <div className="error-box" role="alert"><strong>{error.message}</strong>{PERMISSION_HELP[error.code] && <div>{PERMISSION_HELP[error.code]}</div>}<div className="muted">The crontab was NOT shown as empty because it could not be read.</div></div>}
        {loading && <Skeleton rows={8} />}
        {view && !view.available && <Empty title="crontab is not installed">This server has no crontab command.</Empty>}
        {view?.available && <>
          <div className="row wrap toolbar">
            <input placeholder="Search text" value={search} onChange={e => setSearch(e.target.value)} aria-label="Search crontab" />
            <input placeholder="Schedule contains (e.g. */5)" value={scheduleFilter} onChange={e => setScheduleFilter(e.target.value)} className="mono" />
            <select value={kind} onChange={e => setKind(e.target.value as KindFilter)} aria-label="Line filter">
              <option value="jobs">Jobs</option><option value="enabled">Enabled jobs</option><option value="disabled">Disabled jobs</option><option value="all">All lines (comments, env, blank)</option>
            </select>
            <label className="check"><input type="checkbox" checked={raw} onChange={e => setRaw(e.target.checked)} /> Raw view</label>
            <span className="muted">{view.lineCount.toLocaleString()} lines · {view.jobCount.toLocaleString()} jobs{view.empty ? ' · crontab is empty' : ''}</span>
            <span className="spacer" />
            <button disabled={!writable} onClick={() => setEditing({ schedule: '0 2 * * *', command: '' })}>New entry</button>
            <ExportMenu label="More" items={[{ label: 'Export raw crontab…', onClick: exportRaw }, { label: 'Backups & restore…', onClick: openBackups }]} />
          </div>
          {view.empty && <Empty title={`No cron jobs for ${view.owner}`}>crontab reported that {view.owner} has no crontab.</Empty>}
          {!view.empty && (raw
            ? <pre className="output raw-cron">{view.lines.filter(l => lines.includes(l)).map(l => `${String(l.index + 1).padStart(5)}  ${l.raw}`).join('\n')}</pre>
            : <DataTable columns={columns} rows={lines} rowKey={l => String(l.index)} pageSize={200} dense rowClassName={l => (l.kind === 'disabled_job' ? 'dim' : '')} empty="No lines match the filters." />)}
        </>}
      </>}

      {tab === 'system' && (
        <div>
          <p className="sub">System cron files are read-only here. Lines include a run-as user column.</p>
          <ErrorBox error={systemErr} />
          {!system && !systemErr && <Skeleton rows={6} />}
          {system?.files.map(f => (
            <div key={f.path} className="panel">
              <h2 className="mono">{f.path} <ModeBadge writable={false} /></h2>
              {!f.readable ? <p className="warn">{f.error}</p> : (
                <DataTable dense pageSize={200} columns={[
                  { key: 'n', header: '#', width: 50, value: (l: CronLine) => l.index + 1, className: 'num muted' },
                  { key: 's', header: 'Schedule', width: 120, value: l => l.schedule, render: l => <span className="mono">{l.schedule}</span> },
                  { key: 'u', header: 'User', width: 90, value: l => l.user ?? '' },
                  { key: 'c', header: 'Command / line', value: l => (l.kind === 'job' ? l.command : l.raw), render: l => <span className={`mono ${l.kind === 'job' ? '' : 'muted'}`}>{l.kind === 'job' ? l.command : l.raw}</span> },
                ]} rows={f.lines.filter(l => l.kind !== 'blank')} rowKey={l => String(l.index)} />
              )}
            </div>
          ))}
          {system && system.periodic.length > 0 && (
            <div className="panel"><h2>Periodic scripts (run-parts / anacron)</h2>
              {system.periodic.map(([dir, files]) => <p key={dir}><code>{dir}</code>: {files.length ? files.join(', ') : <span className="muted">empty</span>}</p>)}
            </div>
          )}
        </div>
      )}

      {editing && (
        <Modal title={editing.line ? `Edit line ${editing.line.index + 1}` : `New entry for ${view?.owner}`} onClose={() => setEditing(undefined)}>
          <div className="row wrap">{PRESETS.map(([label, s]) => <button key={s} className="secondary small" onClick={() => setEditing({ ...editing, schedule: s })}>{label}</button>)}</div>
          <label className="field">Schedule (minute hour day-of-month month day-of-week, or @daily…)
            <input className="mono" value={editing.schedule} onChange={e => setEditing({ ...editing, schedule: e.target.value })} />
          </label>
          <p className="muted">{describeCron(editing.schedule) || validateCronLine(`${editing.schedule} x`) || ''}</p>
          <label className="field">Command<input className="mono" value={editing.command} onChange={e => setEditing({ ...editing, command: e.target.value })} placeholder="/usr/local/bin/backup.sh >/dev/null 2>&1" /></label>
          <div className="modal-actions"><button className="secondary" onClick={() => setEditing(undefined)}>Cancel</button><button onClick={save}>Review &amp; apply</button></div>
        </Modal>
      )}
      {backups && (
        <Modal title={`Local backups of ${view?.owner}'s crontab`} onClose={() => setBackups(undefined)}>
          {backups.length === 0 ? <p className="muted">No backups yet. One is created automatically before every change.</p> : (
            <table><thead><tr><th>Created</th><th className="num">Lines</th><th /></tr></thead>
              <tbody>{backups.map(b => <tr key={b.id}><td>{formatDate(Math.floor(b.createdMs / 1000))}</td><td className="num">{b.lines}</td><td><button className="danger small" disabled={!writable} onClick={() => restore(b)}>Restore…</button></td></tr>)}</tbody></table>
          )}
          {!writable && <p className="muted">Unlock editing to restore a backup.</p>}
        </Modal>
      )}
    </section>
  );
}
