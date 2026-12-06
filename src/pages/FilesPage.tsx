import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, formatBytes, formatDate, formatMode, type AppError, type FileEntry, type TransferProgress } from '../api';
import { Empty, ErrorBox, Spinner, useConfirm, useTauriEvent, useToast } from '../components/ui';
import { useSessions } from '../state';

const MAX_PARALLEL = 2;

interface QueueItem extends TransferProgress { sessionId: string; overwrite: boolean; started: boolean }
let queueSeq = 1;

function localParent(p: string): string {
  const trimmed = p.replace(/[\\]+$/, '');
  const i = trimmed.lastIndexOf('\\');
  if (i < 0 || /^[A-Za-z]:$/.test(trimmed)) return '';
  return i <= 2 ? trimmed.slice(0, 3) : trimmed.slice(0, i);
}
function remoteParent(p: string): string {
  const t = p.replace(/\/+$/, '');
  const i = t.lastIndexOf('/');
  return i <= 0 ? '/' : t.slice(0, i);
}
function localJoin(dir: string, name: string) { return dir.endsWith('\\') ? dir + name : `${dir}\\${name}`; }

function Breadcrumb({ path, sep, onNavigate }: { path: string; sep: '/' | '\\'; onNavigate: (p: string) => void }) {
  if (sep === '/') {
    const parts = path.split('/').filter(Boolean);
    return (
      <div className="crumbs">
        <button className="link" onClick={() => onNavigate('/')}>/</button>
        {parts.map((p, i) => <span key={i}><button className="link" onClick={() => onNavigate('/' + parts.slice(0, i + 1).join('/'))}>{p}</button>/</span>)}
      </div>
    );
  }
  const parts = path.split('\\').filter(Boolean);
  return (
    <div className="crumbs">
      <button className="link" onClick={() => onNavigate('')}>This PC</button>
      {parts.map((p, i) => <span key={i}> › <button className="link" onClick={() => onNavigate(i === 0 ? p + '\\' : parts.slice(0, i + 1).join('\\'))}>{p}</button></span>)}
    </div>
  );
}

function Pane({ title, path, sep, entries, loading, error, selected, onSelect, onOpen, onNavigate, onRefresh, toolbar }: {
  title: string; path: string; sep: '/' | '\\'; entries: FileEntry[]; loading: boolean; error?: AppError; selected: Set<string>;
  onSelect: (e: FileEntry, multi: boolean) => void; onOpen: (e: FileEntry) => void; onNavigate: (p: string) => void; onRefresh: () => void; toolbar?: React.ReactNode;
}) {
  return (
    <div className="fpane">
      <div className="fpane-head">
        <strong>{title}</strong>
        <div className="row">
          <button className="secondary small" title="Up" onClick={() => onNavigate(sep === '/' ? remoteParent(path) : localParent(path))}>↑ Up</button>
          <button className="secondary small" onClick={onRefresh}>⟳ Refresh</button>
          {toolbar}
        </div>
      </div>
      <Breadcrumb path={path} sep={sep} onNavigate={onNavigate} />
      <ErrorBox error={error} />
      <div className="ftable-wrap">
        <table className="ftable">
          <thead><tr><th>Name</th><th className="num">Size</th><th>Modified</th>{sep === '/' && <th>Mode</th>}</tr></thead>
          <tbody>
            {entries.map(e => (
              <tr key={e.path} className={selected.has(e.path) ? 'sel' : ''} onClick={ev => onSelect(e, ev.ctrlKey || ev.metaKey)} onDoubleClick={() => onOpen(e)}>
                <td><span className="ficon">{e.kind === 'dir' ? '📁' : e.kind === 'symlink' ? '🔗' : '📄'}</span>{e.name}</td>
                <td className="num">{e.kind === 'file' ? formatBytes(e.size) : ''}</td>
                <td>{formatDate(e.modified)}</td>
                {sep === '/' && <td className="mono">{formatMode(e.permissions)}</td>}
              </tr>
            ))}
          </tbody>
        </table>
        {loading && <div className="pane-loading"><Spinner label="Loading" /></div>}
        {!loading && !error && entries.length === 0 && <div className="muted pad">Empty folder</div>}
      </div>
    </div>
  );
}

export function FilesPage() {
  const { active, activeProfile } = useSessions();
  const toast = useToast();
  const confirm = useConfirm();
  const [localPath, setLocalPath] = useState('');
  const [localEntries, setLocalEntries] = useState<FileEntry[]>([]);
  const [localSel, setLocalSel] = useState<Set<string>>(new Set());
  const [localErr, setLocalErr] = useState<AppError>();
  const [localLoading, setLocalLoading] = useState(false);
  const [remotePath, setRemotePath] = useState('');
  const [remoteEntries, setRemoteEntries] = useState<FileEntry[]>([]);
  const [remoteSel, setRemoteSel] = useState<Set<string>>(new Set());
  const [remoteErr, setRemoteErr] = useState<AppError>();
  const [remoteLoading, setRemoteLoading] = useState(false);
  const [queue, setQueue] = useState<QueueItem[]>([]);
  const sessionId = active?.sessionId;
  const remotePathRef = useRef(remotePath);
  remotePathRef.current = remotePath;
  const localPathRef = useRef(localPath);
  localPathRef.current = localPath;

  const loadLocal = useCallback(async (p: string) => {
    setLocalLoading(true); setLocalErr(undefined);
    try { setLocalEntries(await api.localList(p)); setLocalPath(p); setLocalSel(new Set()); } catch (e) { setLocalErr(e as AppError); } finally { setLocalLoading(false); }
  }, []);
  const loadRemote = useCallback(async (p: string) => {
    if (!sessionId) return;
    setRemoteLoading(true); setRemoteErr(undefined);
    try { setRemoteEntries(await api.sftpList(sessionId, p)); setRemotePath(p); setRemoteSel(new Set()); } catch (e) { setRemoteErr(e as AppError); } finally { setRemoteLoading(false); }
  }, [sessionId]);

  useEffect(() => { api.localHome().then(loadLocal).catch(() => loadLocal('')); }, [loadLocal]);
  useEffect(() => {
    setRemoteEntries([]); setRemotePath('');
    if (sessionId) api.sftpHome(sessionId).then(loadRemote).catch(e => setRemoteErr(e as AppError));
  }, [sessionId, loadRemote]);

  const lastEvent = useRef(new Map<string, TransferProgress>());
  useTauriEvent<TransferProgress>('sftp-transfer-progress', e => {
    const p = e.payload;
    lastEvent.current.set(p.transferId, p);
    setQueue(q => q.map(item => (item.transferId === p.transferId ? { ...item, ...p, name: item.name, started: true } : item)));
    if (p.state === 'completed') {
      toast('success', `${p.direction === 'upload' ? 'Uploaded' : 'Downloaded'} ${p.name} (${p.verification === 'sha256' ? 'SHA-256 verified' : p.verification})`);
      if (p.direction === 'upload') loadRemote(remotePathRef.current); else loadLocal(localPathRef.current);
    } else if (p.state === 'failed') toast('error', `${p.name}: ${p.message}`);
  });

  // Simple scheduler: at most MAX_PARALLEL transfers run at once.
  useEffect(() => {
    const running = queue.filter(q => q.started && (q.state === 'running' || q.state === 'verifying')).length;
    const next = queue.find(q => !q.started && q.state === 'queued');
    if (!next || running >= MAX_PARALLEL) return;
    const tempId = next.transferId;
    setQueue(q => q.map(i => (i.transferId === tempId ? { ...i, started: true, state: 'running' } : i)));
    api.startTransfer(next.sessionId, next.direction, next.source, next.destination, next.overwrite)
      .then(realId => setQueue(q => q.map(i => (i.transferId === tempId ? { ...i, ...(lastEvent.current.get(realId) ?? {}), name: i.name, transferId: realId } : i))))
      .catch((e: AppError) => setQueue(q => q.map(i => (i.transferId === tempId ? { ...i, state: 'failed', message: e.message } : i))));
  }, [queue]);

  const enqueue = async (direction: 'upload' | 'download', sources: FileEntry[]) => {
    if (!sessionId) return;
    const files = sources.filter(s => s.kind === 'file');
    const folders = sources.filter(s => s.kind === 'dir');
    const destination = direction === 'upload' ? remotePath : localPath;
    if (!destination) { toast('error', 'Open a destination folder first.'); return; }
    if (!files.length && !folders.length) return;
    const joinDest = (rel: string) => (direction === 'upload' ? `${destination.replace(/\/+$/, '')}/${rel}` : localJoin(destination, rel.split('/').join('\\')));
    try {
      // Expand folders into a plan of directories + files (symlinks/special files are skipped, never followed).
      const items: { name: string; source: string; destination: string; size: number }[] = files.map(f => ({ name: f.name, source: f.path, destination, size: f.size }));
      const plans = [];
      for (const folder of folders) {
        const plan = direction === 'upload' ? await api.localTree(folder.path) : await api.remoteTree(sessionId, folder.path);
        plans.push(plan);
        for (const f of plan.files) items.push({ name: `${f.relDir}/${f.name}`, source: f.path, destination: joinDest(f.relDir), size: f.size });
        if (plan.skipped.length) toast('info', `${plan.skipped.length} symlink/special item(s) in ${folder.name} were skipped.`);
      }
      const conflicts = await api.transferConflicts(sessionId, direction, [...files.map(f => f.path), ...folders.map(f => f.path)], destination);
      let overwrite = false;
      if (conflicts.length) {
        overwrite = await confirm({
          title: 'Overwrite existing items?', danger: true, confirmLabel: 'Overwrite',
          body: <><p>These already exist at the destination. Files will be replaced; folders are merged and files inside them with the same name are replaced:</p><ul>{conflicts.map(c => <li key={c}><code>{c}</code></li>)}</ul></>,
          typeToConfirm: direction === 'upload' && activeProfile?.environment === 'production' ? 'overwrite' : undefined,
        });
        if (!overwrite) return;
      }
      for (const plan of plans) await api.prepareFolderTransfer(sessionId, direction, destination, plan.dirs);
      if (!items.length) { toast('success', 'Folder structure created (no files to copy).'); return; }
      setQueue(q => [...q, ...items.map(it => ({
        transferId: `queued-${queueSeq++}`, sessionId, direction, name: it.name, source: it.source, destination: it.destination, transferred: 0, total: it.size,
        state: 'queued' as const, message: '', verification: 'pending', overwrite, started: false,
      }))]);
    } catch (e) { toast('error', (e as AppError).message); }
  };

  const selectIn = (set: Set<string>, setter: (s: Set<string>) => void) => (e: FileEntry, multi: boolean) => {
    const n = new Set(multi ? set : []);
    if (multi && n.has(e.path)) n.delete(e.path); else n.add(e.path);
    setter(n);
  };
  const remoteSelected = useMemo(() => remoteEntries.filter(e => remoteSel.has(e.path)), [remoteEntries, remoteSel]);
  const localSelected = useMemo(() => localEntries.filter(e => localSel.has(e.path)), [localEntries, localSel]);

  const mkdir = async () => {
    const name = window.prompt('New folder name');
    if (!name || !sessionId) return;
    try { await api.sftpMkdir(sessionId, remotePath, name); loadRemote(remotePath); } catch (e) { toast('error', (e as AppError).message); }
  };
  const rename = async () => {
    const target = remoteSelected[0];
    if (!target || !sessionId) return;
    const name = window.prompt(`Rename ${target.name} to`, target.name);
    if (!name || name === target.name) return;
    try { await api.sftpRename(sessionId, target.path, name); loadRemote(remotePath); } catch (e) { toast('error', (e as AppError).message); }
  };
  const chmod = async () => {
    const target = remoteSelected[0];
    if (!target || !sessionId) return;
    const value = window.prompt(`Permissions for ${target.name} (octal, e.g. 644)`, target.permissions != null ? target.permissions.toString(8) : '644');
    if (!value) return;
    if (!/^[0-7]{3,4}$/.test(value)) { toast('error', 'Enter an octal mode such as 644 or 0755.'); return; }
    try { await api.sftpChmod(sessionId, target.path, parseInt(value, 8)); loadRemote(remotePath); } catch (e) { toast('error', (e as AppError).message); }
  };
  const remove = async () => {
    if (!remoteSelected.length || !sessionId) return;
    const hasDir = remoteSelected.some(e => e.kind === 'dir');
    const ok = await confirm({
      title: `Delete ${remoteSelected.length} item(s)?`, danger: true, confirmLabel: 'Delete permanently',
      body: <><p>This permanently deletes from <strong>{active?.host}</strong>:</p><ul>{remoteSelected.map(e => <li key={e.path}><code>{e.path}</code>{e.kind === 'dir' && ' (folder and everything inside)'}</li>)}</ul><p>This cannot be undone.</p></>,
      typeToConfirm: hasDir || activeProfile?.environment === 'production' ? 'delete' : undefined,
    });
    if (!ok) return;
    for (const e of remoteSelected) {
      try { const n = await api.sftpDelete(sessionId, e.path, e.kind === 'dir'); toast('success', `Deleted ${e.name} (${n} item${n === 1 ? '' : 's'})`); }
      catch (err) { toast('error', `${e.name}: ${(err as AppError).message}`); }
    }
    loadRemote(remotePath);
  };

  if (!active) return <section className="page"><Empty title="No active SSH session">Connect to a server to browse its files over SFTP.</Empty></section>;
  const activeTransfers = queue.filter(q => q.state === 'running' || q.state === 'verifying' || q.state === 'queued').length;
  return (
    <section className="page files-page">
      <div className="panes2">
        <Pane title="This computer" path={localPath} sep={'\\'} entries={localEntries} loading={localLoading} error={localErr} selected={localSel}
          onSelect={selectIn(localSel, setLocalSel)} onOpen={e => (e.kind === 'dir' ? loadLocal(e.path) : enqueue('upload', [e]))}
          onNavigate={loadLocal} onRefresh={() => loadLocal(localPath)}
          toolbar={<button className="small" disabled={!localSelected.length || !remotePath} onClick={() => enqueue('upload', localSelected)}>Upload →</button>} />
        <Pane title={`${active.username}@${active.host}`} path={remotePath} sep="/" entries={remoteEntries} loading={remoteLoading} error={remoteErr} selected={remoteSel}
          onSelect={selectIn(remoteSel, setRemoteSel)} onOpen={e => (e.kind === 'dir' ? loadRemote(e.path) : enqueue('download', [e]))}
          onNavigate={loadRemote} onRefresh={() => loadRemote(remotePath)}
          toolbar={<>
            <button className="small" disabled={!remoteSelected.length || !localPath} onClick={() => enqueue('download', remoteSelected)}>← Download</button>
            <button className="secondary small" onClick={mkdir}>New folder</button>
            <button className="secondary small" disabled={remoteSelected.length !== 1} onClick={rename}>Rename</button>
            <button className="secondary small" disabled={remoteSelected.length !== 1} onClick={chmod}>Permissions</button>
            <button className="danger small" disabled={!remoteSelected.length} onClick={remove}>Delete…</button>
          </>} />
      </div>
      <div className="queue">
        <div className="queue-head">
          <strong>Transfers</strong><span className="muted">{activeTransfers} active · integrity verified with SHA-256 · partial files are never left behind</span>
          <button className="secondary small" onClick={() => setQueue(q => q.filter(i => i.state === 'running' || i.state === 'verifying' || i.state === 'queued'))}>Clear finished</button>
        </div>
        {queue.length === 0 && <div className="muted pad">Double-click a file or use Upload/Download. Ctrl+click selects several files.</div>}
        {queue.map(item => {
          const pct = item.total ? Math.min(100, Math.round((item.transferred / item.total) * 100)) : item.state === 'completed' ? 100 : 0;
          return (
            <div key={item.transferId} className={`qrow ${item.state}`}>
              <span className="qdir">{item.direction === 'upload' ? '↑' : '↓'}</span>
              <span className="qname" title={`${item.source} → ${item.destination}`}>{item.name}</span>
              <div className="bar"><div style={{ width: `${pct}%` }} /></div>
              <span className="qstate">{item.state === 'running' ? `${pct}% · ${formatBytes(item.transferred)} / ${formatBytes(item.total)}` : item.state}{item.state === 'completed' && item.verification === 'sha256' ? ' ✓ SHA-256' : ''}</span>
              {item.message && item.state !== 'completed' && <span className="qmsg">{item.message}</span>}
              {(item.state === 'running' || item.state === 'verifying') && !item.transferId.startsWith('queued-') && (
                <button className="secondary small" onClick={() => api.cancelTransfer(item.transferId).catch(() => {})}>Cancel</button>
              )}
              {item.state === 'queued' && <button className="secondary small" onClick={() => setQueue(q => q.filter(i => i.transferId !== item.transferId))}>Remove</button>}
            </div>
          );
        })}
      </div>
    </section>
  );
}
