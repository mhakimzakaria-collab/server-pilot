import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, type AppError, type ExecOutput, type ServiceList, type ServiceRow } from '../api';
import { Empty, ErrorBox, Modal, Spinner, useConfirm, useToast } from '../components/ui';
import { Skeleton } from '../components/DataTable';
import { useSessions } from '../state';
import { aiContext } from '../aiContext';

export function ServicesPage() {
  const { active, activeProfile } = useSessions();
  const toast = useToast();
  const confirm = useConfirm();
  const [list, setList] = useState<ServiceList>();
  const [error, setError] = useState<AppError>();
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState('');
  const [output, setOutput] = useState<{ title: string; out: ExecOutput }>();
  const [busy, setBusy] = useState<string>();
  const [useSudo, setUseSudo] = useState(true);
  const [sudoPassword, setSudoPassword] = useState(true);
  const sessionId = active?.sessionId;

  const load = useCallback(async () => {
    if (!sessionId) return;
    setLoading(true);
    try { setList(await api.services(sessionId)); setError(undefined); } catch (e) { setError(e as AppError); } finally { setLoading(false); }
  }, [sessionId]);
  useEffect(() => { setList(undefined); load(); }, [load]);

  const rows = useMemo(() => (list?.services ?? []).filter(s => !filter || s.name.toLowerCase().includes(filter.toLowerCase()) || s.description.toLowerCase().includes(filter.toLowerCase())), [list, filter]);

  const status = async (s: ServiceRow) => {
    if (!sessionId || !list) return;
    setBusy(s.name);
    try { setOutput({ title: `Status: ${s.name}`, out: await api.serviceStatus(sessionId, list.manager, s.name) }); } catch (e) { toast('error', (e as AppError).message); } finally { setBusy(undefined); }
  };
  const act = async (s: ServiceRow, action: string) => {
    if (!sessionId || !list || !active) return;
    const prod = activeProfile?.environment === 'production';
    const ok = await confirm({
      title: `${action[0].toUpperCase()}${action.slice(1)} ${s.name}?`, danger: action === 'stop' || action === 'disable' || prod, confirmLabel: action,
      body: <p>This runs <code>{list.manager === 'systemd' ? `systemctl ${action} ${s.name}` : `service ${s.name} ${action}`}</code>{useSudo ? ' with sudo' : ''} on <strong>{active.host}</strong> ({activeProfile?.environment}). It may interrupt users of this service.</p>,
      typeToConfirm: prod ? s.name : undefined,
    });
    if (!ok) return;
    setBusy(s.name);
    try {
      const out = await api.serviceAction(sessionId, list.manager, s.name, action, useSudo ? 'sudo' : 'none', useSudo && sudoPassword);
      setOutput({ title: `${action} ${s.name} — exit ${out.exitCode ?? '?'}`, out });
      toast(out.exitCode === 0 ? 'success' : 'error', `${action} ${s.name}: ${out.exitCode === 0 ? 'done' : `failed (exit ${out.exitCode})`}`);
      load();
    } catch (e) { toast('error', (e as AppError).message); } finally { setBusy(undefined); }
  };

  if (!active) return <section className="page"><Empty title="No active SSH session">Connect to a server to manage its services.</Empty></section>;
  return (
    <section className="page">
      <div className="page-head">
        <div><h1>Services</h1><p className="sub">{list ? (list.manager === 'none' ? 'No supported service manager detected (systemd or SysV init).' : `Detected ${list.manager === 'systemd' ? 'systemd' : 'SysV init (service/chkconfig)'} · ${list.services.length} services`) : 'Detecting service manager…'}</p></div>
        <div className="row">
          <label className="check"><input type="checkbox" checked={useSudo} onChange={e => setUseSudo(e.target.checked)} /> Use sudo</label>
          {useSudo && activeProfile?.authMethod === 'password' && <label className="check" title="The stored SSH password is passed to sudo over the encrypted channel's stdin; it is never shown or logged."><input type="checkbox" checked={sudoPassword} onChange={e => setSudoPassword(e.target.checked)} /> Use stored SSH password for sudo</label>}
          <input placeholder="Filter services" value={filter} onChange={e => setFilter(e.target.value)} />
          <button className="secondary" onClick={load} disabled={loading}>{loading ? <Spinner /> : 'Refresh'}</button>
        </div>
      </div>
      <ErrorBox error={error} />
      {loading && !list && <Skeleton rows={8} />}
      {list && list.manager === 'none' && <Empty title="No service manager detected">Neither systemd nor SysV init scripts were found on this server.</Empty>}
      <table>
        <thead><tr><th>Service</th><th>State</th><th>Boot</th><th>Description</th><th>Actions</th></tr></thead>
        <tbody>
          {rows.map(s => (
            <tr key={s.name}>
              <td className="mono">{s.name}</td>
              <td><span className={s.active === 'active' ? 'ok' : s.active === 'failed' ? 'crit' : 'muted'}>● {s.active}{s.sub && s.sub !== s.active ? ` (${s.sub})` : ''}</span></td>
              <td>{s.enabled || '—'}</td>
              <td className="muted">{s.description}</td>
              <td className="actions-cell">
                {busy === s.name ? <Spinner /> : <>
                  <button className="secondary small" onClick={() => status(s)}>Status</button>
                  <button className="small" onClick={() => act(s, 'start')}>Start</button>
                  <button className="small" onClick={() => act(s, 'restart')}>Restart</button>
                  <button className="danger small" onClick={() => act(s, 'stop')}>Stop</button>
                  <select className="small" value="" onChange={e => e.target.value && act(s, e.target.value)} aria-label={`More actions for ${s.name}`}>
                    <option value="">More…</option><option value="reload">Reload</option><option value="enable">Enable at boot</option><option value="disable">Disable at boot</option>
                  </select>
                </>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {output && (
        <Modal title={output.title} onClose={() => setOutput(undefined)} wide>
          <pre className="output">{output.out.stdout || '(no output)'}{output.out.stderr ? `\n--- stderr ---\n${output.out.stderr}` : ''}</pre>
        </Modal>
      )}
    </section>
  );
}
