import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, type AppError, type DatabaseProfile, type DbState, type QueryResult, type RowChange, type TableMeta } from '../api';
import { Empty, ErrorBox, Modal, Spinner, useConfirm, useToast } from '../components/ui';
import { ModeBadge, Skeleton } from '../components/DataTable';
import { useSessions } from '../state';
import { aiContext } from '../aiContext';

const blank: DatabaseProfile = { id: '', name: '', serverProfileId: null, dbHost: '127.0.0.1', dbPort: 3306, dbUser: '', defaultDatabase: '', readOnly: true };
const PAGE = 200;

function ResultGrid({ result }: { result: QueryResult }) {
  if (!result.columns.length) return <p className="muted">{result.affectedRows} row(s) affected · {result.elapsedMs} ms</p>;
  return (
    <div className="grid-wrap">
      <table className="grid">
        <thead><tr>{result.columns.map((c, i) => <th key={i}>{c}</th>)}</tr></thead>
        <tbody>{result.rows.map((r, i) => <tr key={i}>{r.map((v, j) => <td key={j} className={v === null ? 'null' : ''}>{v === null ? 'NULL' : String(v)}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

function DbProfileEditor({ profile, onSaved, onClose }: { profile?: DatabaseProfile; onSaved: () => void; onClose: () => void }) {
  const { profiles } = useSessions();
  const [form, setForm] = useState<DatabaseProfile>(profile ?? blank);
  const [password, setPassword] = useState('');
  const [error, setError] = useState<AppError>();
  const set = <K extends keyof DatabaseProfile>(k: K, v: DatabaseProfile[K]) => setForm(f => ({ ...f, [k]: v }));
  const save = async () => {
    try { await api.saveDbProfile({ ...form, defaultDatabase: form.defaultDatabase || null }, password); onSaved(); } catch (e) { setError(e as AppError); }
  };
  return (
    <Modal title={profile ? `Edit ${profile.name}` : 'New database connection'} onClose={onClose}>
      <form onSubmit={e => { e.preventDefault(); save(); }} autoComplete="off">
        <div className="grid2">
          <label className="field">Name<input value={form.name} onChange={e => set('name', e.target.value)} required /></label>
          <label className="field">Reach through
            <select value={form.serverProfileId ?? ''} onChange={e => set('serverProfileId', e.target.value || null)}>
              <option value="">Direct (this PC / loopback only)</option>
              {profiles.map(p => <option key={p.id} value={p.id}>SSH tunnel via {p.name}</option>)}
            </select>
          </label>
          <label className="field">Database host {form.serverProfileId ? '(as seen from the server)' : ''}<input value={form.dbHost} onChange={e => set('dbHost', e.target.value)} required /></label>
          <label className="field">Port<input type="number" value={form.dbPort} onChange={e => set('dbPort', Number(e.target.value))} required /></label>
          <label className="field">User<input value={form.dbUser} onChange={e => set('dbUser', e.target.value)} required /></label>
          <label className="field">Password<input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="new-password" placeholder="Stored only in Windows Credential Manager" /></label>
          <label className="field">Default database<input value={form.defaultDatabase ?? ''} onChange={e => set('defaultDatabase', e.target.value)} /></label>
          <label className="field">Access mode
            <select value={form.readOnly ? 'ro' : 'rw'} onChange={e => set('readOnly', e.target.value === 'ro')} aria-label="Access mode">
              <option value="ro">Read-only (recommended; enforced by the server)</option>
              <option value="rw">Read-write (write mode must still be enabled per session)</option>
            </select>
          </label>
        </div>
        <p className="muted">Read-write only allows ServerPilot to send writes; the database user's own privileges still apply.</p>
        <ErrorBox error={error} />
        <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>Cancel</button><button type="submit">Save</button></div>
      </form>
    </Modal>
  );
}

type Pending = { updates: Record<string, { key: Record<string, unknown>; set: Record<string, unknown> }>; deletes: Record<string, Record<string, unknown>>; inserts: Record<string, unknown>[] };
const noPending = (): Pending => ({ updates: {}, deletes: {}, inserts: [] });

export function DatabasePage() {
  const { sessions, profiles: servers } = useSessions();
  const toast = useToast();
  const confirm = useConfirm();
  const [profiles, setProfiles] = useState<DatabaseProfile[]>([]);
  const [editing, setEditing] = useState<DatabaseProfile | 'new'>();
  const [conn, setConn] = useState<{ id: string; profile: DatabaseProfile }>();
  const [st, setSt] = useState<DbState>();
  const [dbs, setDbs] = useState<string[]>([]);
  const [db, setDb] = useState<string>();
  const [tables, setTables] = useState<QueryResult>();
  const [table, setTable] = useState<string>();
  const [meta, setMeta] = useState<TableMeta>();
  const [data, setData] = useState<QueryResult>();
  const [offset, setOffset] = useState(0);
  const [schema, setSchema] = useState<{ columns: QueryResult; createStatement: string }>();
  const [sql, setSql] = useState('SELECT 1;');
  const [result, setResult] = useState<QueryResult>();
  const [error, setError] = useState<AppError>();
  const [busy, setBusy] = useState(false);
  const [history, setHistory] = useState<{ timestamp: number; query: string }[]>([]);
  const [tab, setTab] = useState<'data' | 'sql' | 'schema'>('data');
  const [pending, setPending] = useState<Pending>(noPending());
  const [editCell, setEditCell] = useState<{ row: number; col: string; value: string; isNull: boolean }>();
  const [newRow, setNewRow] = useState<Record<string, string>>();

  const server = conn ? servers.find(s => s.id === conn.profile.serverProfileId) : undefined;
  const production = server?.environment === 'production';
  const canEditGrid = !!st?.writeMode && !!meta && meta.keyColumns.length > 0;
  const pendingCount = Object.keys(pending.updates).length + Object.keys(pending.deletes).length + pending.inserts.length;

  const loadProfiles = useCallback(() => api.dbProfiles().then(setProfiles).catch(e => toast('error', (e as AppError).message)), [toast]);
  useEffect(() => { loadProfiles(); }, [loadProfiles]);
  useEffect(() => () => { if (conn) api.dbDisconnect(conn.id).catch(() => {}); }, [conn]);

  const connect = async (p: DatabaseProfile) => {
    setBusy(true); setError(undefined);
    try {
      const session = p.serverProfileId ? sessions.find(s => s.profileId === p.serverProfileId) : undefined;
      if (p.serverProfileId && !session) throw { code: 'ssh_required', message: `Connect to ${servers.find(s => s.id === p.serverProfileId)?.name ?? 'the server'} first; the database is reached through its SSH tunnel.` };
      const id = await api.dbConnect(p.id, session?.sessionId);
      setConn({ id, profile: p });
      setSt(await api.dbState(id));
      const list = await api.dbDatabases(id);
      setDbs(list);
      const initial = p.defaultDatabase && list.includes(p.defaultDatabase) ? p.defaultDatabase : undefined;
      setDb(initial); setTables(initial ? await api.dbTables(id, initial) : undefined);
      setHistory(await api.dbHistory(p.id));
    } catch (e) { setError(e as AppError); } finally { setBusy(false); }
  };
  const disconnect = async () => {
    if (st?.inTransaction && !(await confirm({ title: 'Roll back open transaction?', danger: true, confirmLabel: 'Roll back and disconnect', body: `${st.pendingStatements} uncommitted statement(s) will be rolled back.` }))) return;
    if (conn) await api.dbDisconnect(conn.id).catch(() => {});
    setConn(undefined); setSt(undefined); setDbs([]); setDb(undefined); setTables(undefined); setResult(undefined); setSchema(undefined); setData(undefined); setMeta(undefined); setPending(noPending());
  };

  const loadData = async (database: string, name: string, off: number) => {
    if (!conn) return;
    setBusy(true); setError(undefined);
    try {
      const [rows, m, sch] = await Promise.all([api.dbBrowse(conn.id, database, name, PAGE, off), api.dbTableMeta(conn.id, database, name), api.dbSchema(conn.id, database, name)]);
      setData(rows); setMeta(m); setSchema(sch); setOffset(off);
    } catch (e) { setError(e as AppError); } finally { setBusy(false); }
  };
  const pickDb = async (name: string) => {
    if (!conn) return;
    setDb(name); setTable(undefined); setSchema(undefined); setData(undefined); setMeta(undefined); setPending(noPending());
    try { setTables(await api.dbTables(conn.id, name)); } catch (e) { setError(e as AppError); }
  };
  const pickTable = async (name: string) => {
    if (!db) return;
    if (pendingCount && !(await confirm({ title: 'Discard pending changes?', body: `${pendingCount} unapplied change(s) will be discarded.`, danger: true }))) return;
    setTable(name); setPending(noPending()); setTab('data');
    setSql(`SELECT * FROM \`${db}\`.\`${name.replace(/`/g, '``')}\` LIMIT 200;`);
    loadData(db, name, 0);
  };

  const toggleWrite = async () => {
    if (!conn || !st) return;
    if (!st.writeMode) {
      const ok = await confirm({
        title: `Enable write mode on ${conn.profile.name}?`, danger: true, confirmLabel: 'Enable write mode',
        body: <><p>Writes become possible on <strong>{conn.profile.dbUser}@{conn.profile.dbHost}</strong>{server ? ` via ${server.name} (${server.environment})` : ''}. Every change still needs review, runs in a transaction you commit or roll back, and is audited.</p>
          <p className="muted">The database user's own privileges still apply; write mode does not grant permissions.</p></>,
        typeToConfirm: production ? `WRITE ${conn.profile.name}` : undefined,
      });
      if (!ok) return;
    }
    try { setSt(await api.dbSetWriteMode(conn.id, !st.writeMode)); } catch (e) { toast('error', (e as AppError).message); }
  };

  const tx = async (action: 'commit' | 'rollback') => {
    if (!conn || !st) return;
    if (action === 'commit') {
      const ok = await confirm({ title: `Commit ${st.pendingStatements} statement(s)?`, confirmLabel: 'Commit', danger: production, body: <p>Changes become permanent on <strong>{conn.profile.name}</strong>.</p>, typeToConfirm: production ? 'commit' : undefined });
      if (!ok) return;
    }
    try {
      setSt(await api.dbTransaction(conn.id, action));
      toast('success', action === 'commit' ? 'Transaction committed' : 'Transaction rolled back');
      if (db && table) loadData(db, table, offset);
    } catch (e) { toast('error', (e as AppError).message); setSt(await api.dbState(conn.id).catch(() => st)); }
  };

  // ---- grid editing ----
  const rowKey = (row: unknown[]) => {
    if (!meta || !data) return undefined;
    const k: Record<string, unknown> = {};
    for (const c of meta.keyColumns) k[c] = row[data.columns.indexOf(c)];
    return k;
  };
  const cellValue = (ri: number, col: string) => {
    const row = data!.rows[ri];
    const k = JSON.stringify(rowKey(row));
    const upd = pending.updates[k]?.set;
    return upd && col in upd ? upd[col] : row[data!.columns.indexOf(col)];
  };
  const commitCell = () => {
    if (!editCell || !data) return;
    const row = data.rows[editCell.row];
    const key = rowKey(row)!;
    const k = JSON.stringify(key);
    const original = row[data.columns.indexOf(editCell.col)];
    const value = editCell.isNull ? null : editCell.value;
    setPending(p => {
      const set = { ...(p.updates[k]?.set ?? {}) };
      if (value === original || (original !== null && value === String(original))) delete set[editCell.col]; else set[editCell.col] = value;
      const updates = { ...p.updates };
      if (Object.keys(set).length) updates[k] = { key, set }; else delete updates[k];
      return { ...p, updates };
    });
    setEditCell(undefined);
  };
  const toggleDelete = (ri: number) => {
    const key = rowKey(data!.rows[ri])!;
    const k = JSON.stringify(key);
    setPending(p => { const deletes = { ...p.deletes }; if (deletes[k]) delete deletes[k]; else deletes[k] = key; return { ...p, deletes }; });
  };

  const changeList = (): RowChange[] => [
    ...pending.inserts.map(values => ({ op: 'insert' as const, values })),
    ...Object.values(pending.updates).filter(u => !pending.deletes[JSON.stringify(u.key)]).map(u => ({ op: 'update' as const, key: u.key, set: u.set })),
    ...Object.values(pending.deletes).map(key => ({ op: 'delete' as const, key })),
  ];
  const describe = (c: RowChange) => {
    const t = `\`${db}\`.\`${table}\``;
    const where = (k: Record<string, unknown>) => Object.entries(k).map(([c, v]) => `\`${c}\` = ${JSON.stringify(v)}`).join(' AND ');
    if (c.op === 'insert') return `INSERT INTO ${t} (${Object.keys(c.values).join(', ')}) VALUES (${Object.values(c.values).map(v => JSON.stringify(v)).join(', ')})`;
    if (c.op === 'update') return `UPDATE ${t} SET ${Object.entries(c.set).map(([k, v]) => `\`${k}\` = ${JSON.stringify(v)}`).join(', ')} WHERE ${where(c.key)}`;
    return `DELETE FROM ${t} WHERE ${where(c.key)}`;
  };
  const applyPending = async () => {
    if (!conn || !db || !table) return;
    const changes = changeList();
    const deletes = changes.filter(c => c.op === 'delete').length;
    const ok = await confirm({
      title: `Apply ${changes.length} change(s) to ${db}.${table}?`, danger: deletes > 0 || production, confirmLabel: 'Apply in transaction',
      body: <><p>Statements run as parameterized queries inside a transaction. Each UPDATE/DELETE must match exactly one row by {meta?.keyKind === 'primary' ? 'primary key' : 'unique key'} ({meta?.keyColumns.join(', ')}), otherwise everything is rolled back. You then commit or roll back.</p>
        <pre className="output">{changes.map(describe).join('\n')}</pre></>,
      typeToConfirm: deletes > 0 && production ? `DELETE ${deletes}` : undefined,
    });
    if (!ok) return;
    try {
      const r = await api.dbApplyChanges(conn.id, db, table, changes);
      setSt(r.state); setPending(noPending());
      toast('success', `${r.results.length} statement(s) applied — transaction open: commit or roll back.`);
      loadData(db, table, offset);
    } catch (e) { setError(e as AppError); setSt(await api.dbState(conn.id).catch(() => st)); }
  };

  const run = async () => {
    if (!conn) return;
    setError(undefined);
    try {
      const a = await api.classifySql(sql);
      let confirmed = false, unrestricted = false;
      if (a.risk !== 'read') {
        if (conn.profile.readOnly) { setError({ code: 'read_only', message: 'This connection profile is read-only (enforced by the server). Edit the profile to allow write mode.' }); return; }
        if (!st?.writeMode) { setError({ code: 'write_mode_off', message: 'Enable write mode for this connection before running modifying statements.' }); return; }
        confirmed = await confirm({
          title: a.risk === 'destructive' ? 'Run DESTRUCTIVE statement?' : 'Run modifying statement?', danger: true, confirmLabel: 'Execute',
          body: <><p>Target: <strong>{conn.profile.name}</strong>{db ? ` · schema ${db}` : ''}{server ? ` · ${server.environment}` : ''}{st.inTransaction ? ' · inside the open transaction' : ' · autocommit (use Begin transaction to allow rollback)'}.</p>
            {a.unrestricted && <p className="crit">This statement has no WHERE clause and will affect EVERY row in the table.</p>}
            {a.implicitCommit && <p className="warn">DDL statements commit any open transaction implicitly and cannot be rolled back.</p>}
            <pre className="output">{sql}</pre></>,
          typeToConfirm: a.unrestricted ? 'affect all rows' : a.risk === 'destructive' || production ? 'execute' : undefined,
        });
        if (!confirmed) return;
        unrestricted = a.unrestricted;
      }
      setBusy(true);
      const r = await api.dbQuery(conn.id, sql, confirmed, unrestricted);
      setResult(r.result); setSt(r.state); setTab('sql');
      setHistory(await api.dbHistory(conn.profile.id));
    } catch (e) { setError(e as AppError); } finally { setBusy(false); }
  };

  const exportResult = async (r: QueryResult, name: string) => {
    try { const p = await api.exportTableCsv(r.columns, r.rows, name); if (p) toast('success', `Exported to ${p}`); } catch (e) { toast('error', (e as AppError).message); }
  };

  const columnsMeta = useMemo(() => new Map((meta?.columns ?? []).map(c => [c.name, c])), [meta]);

  if (!conn) {
    return (
      <section className="page">
        <div className="page-head"><div><h1>Databases</h1><p className="sub">MySQL / MariaDB through an encrypted SSH tunnel. Passwords stay in Windows Credential Manager.</p></div>
          <button onClick={() => setEditing('new')}>New connection</button></div>
        <ErrorBox error={error} />
        {profiles.length === 0 ? <Empty title="No database connections">Create one to browse schemas and run queries.</Empty> : (
          <table><thead><tr><th>Name</th><th>Route</th><th>User</th><th>Mode</th><th /></tr></thead>
            <tbody>{profiles.map(p => (
              <tr key={p.id}>
                <td>{p.name}</td>
                <td>{p.serverProfileId ? `SSH via ${servers.find(s => s.id === p.serverProfileId)?.name ?? '(missing profile)'} → ${p.dbHost}:${p.dbPort}` : `Direct ${p.dbHost}:${p.dbPort}`}</td>
                <td>{p.dbUser}</td><td><ModeBadge writable={!p.readOnly} label={p.readOnly ? 'Read-only' : 'Read-write (opt-in per session)'} /></td>
                <td className="actions-cell">
                  <button className="small" disabled={busy} onClick={() => connect(p)}>{busy ? <Spinner /> : 'Connect'}</button>
                  <button className="secondary small" onClick={() => setEditing(p)}>Edit</button>
                  <button className="danger small" onClick={async () => { if (await confirm({ title: `Delete ${p.name}?`, body: 'Removes the profile and its stored password.', danger: true })) { await api.deleteDbProfile(p.id).catch(() => {}); loadProfiles(); } }}>Delete</button>
                </td>
              </tr>))}</tbody></table>
        )}
        {editing && <DbProfileEditor profile={editing === 'new' ? undefined : editing} onClose={() => setEditing(undefined)} onSaved={() => { setEditing(undefined); loadProfiles(); }} />}
      </section>
    );
  }

  return (
    <section className="page db-page">
      <aside className="db-tree">
        <div className="row"><strong>{conn.profile.name}</strong><button className="secondary small" onClick={disconnect}>Disconnect</button></div>
        <span className="muted small-text">{st?.serverVersion}</span>
        <label className="field">Database<select value={db ?? ''} onChange={e => pickDb(e.target.value)}><option value="">Select…</option>{dbs.map(d => <option key={d}>{d}</option>)}</select></label>
        <div className="tables">{tables?.rows.map(r => {
          const name = String(r[0]);
          return <button key={name} className={`log-source ${table === name ? 'selected' : ''}`} onClick={() => pickTable(name)}><span>{name}</span><small>{r[3] != null ? `~${r[3]} rows` : String(r[1])}</small></button>;
        })}</div>
      </aside>
      <div className="db-main">
        {production && <div className="banner prod">PRODUCTION database ({server?.name}) — write mode requires typed confirmation; destructive changes require typed confirmation.</div>}
        <div className="row wrap mode-bar">
          {conn.profile.readOnly
            ? <ModeBadge writable={false} label={`Read-only profile${st?.serverEnforcedReadOnly ? ' · enforced by server' : ''}`} />
            : <><ModeBadge writable={!!st?.writeMode} label={st?.writeMode ? 'Write mode ON' : `Read-only session${st?.serverEnforcedReadOnly ? ' (server-enforced)' : ''}`} />
              <button className={st?.writeMode ? 'secondary small' : 'danger small'} disabled={st?.inTransaction} onClick={toggleWrite}>{st?.writeMode ? 'Leave write mode' : 'Enable write mode…'}</button></>}
          {st?.writeMode && !st.inTransaction && <button className="secondary small" onClick={async () => setSt(await api.dbTransaction(conn.id, 'begin'))}>Begin transaction</button>}
          {st?.inTransaction && <span className="tx-bar">● Transaction open · {st.pendingStatements} uncommitted statement(s)
            <button className="small" onClick={() => tx('commit')}>Commit</button><button className="secondary small" onClick={() => tx('rollback')}>Roll back</button></span>}
        </div>
        <div className="seg">
          <button className={tab === 'data' ? 'selected' : ''} disabled={!table} onClick={() => setTab('data')}>Data</button>
          <button className={tab === 'sql' ? 'selected' : ''} onClick={() => setTab('sql')}>SQL</button>
          <button className={tab === 'schema' ? 'selected' : ''} disabled={!schema} onClick={() => setTab('schema')}>Schema</button>
        </div>
        <ErrorBox error={error} />

        {tab === 'data' && table && (busy && !data ? <Skeleton rows={8} /> : data && <>
          <div className="row wrap">
            <strong className="mono">{db}.{table}</strong>
            {meta?.keyColumns.length ? <span className="muted">Row identity: {meta.keyKind} key ({meta.keyColumns.join(', ')})</span> : null}
            <span className="spacer" />
            <button className="secondary small" disabled={offset === 0} onClick={() => db && loadData(db, table, Math.max(0, offset - PAGE))}>Prev</button>
            <span className="muted">rows {offset + 1}–{offset + data.rows.length}</span>
            <button className="secondary small" disabled={data.rows.length < PAGE} onClick={() => db && loadData(db, table, offset + PAGE)}>Next</button>
            <button className="secondary small" onClick={() => exportResult(data, `${db}-${table}`)}>Export CSV</button>
            {canEditGrid && <button className="small" onClick={() => setNewRow({})}>Insert row…</button>}
          </div>
          {meta?.editDisabledReason && <div className="banner warnbox">{meta.editDisabledReason}</div>}
          {!st?.writeMode && meta?.keyColumns.length ? <p className="muted">Grid is read-only. {conn.profile.readOnly ? 'This profile is read-only.' : 'Enable write mode to edit cells (double-click).'}</p> : null}
          <div className="grid-wrap">
            <table className="grid editable">
              <thead><tr>{canEditGrid && <th />}{data.columns.map(c => <th key={c} title={columnsMeta.get(c)?.columnType}>{c}{meta?.keyColumns.includes(c) ? ' 🔑' : ''}</th>)}</tr></thead>
              <tbody>{data.rows.map((row, ri) => {
                const k = JSON.stringify(rowKey(row));
                const deleted = !!pending.deletes[k];
                return (
                  <tr key={ri} className={deleted ? 'pending-delete' : pending.updates[k] ? 'pending-update' : ''}>
                    {canEditGrid && <td><button className="icon" title={deleted ? 'Undo delete' : 'Mark row for deletion'} aria-label="Toggle delete" onClick={() => toggleDelete(ri)}>{deleted ? '↺' : '🗑'}</button></td>}
                    {data.columns.map(c => {
                      const v = cellValue(ri, c);
                      const changed = pending.updates[k]?.set && c in pending.updates[k].set;
                      if (editCell && editCell.row === ri && editCell.col === c) return (
                        <td key={c} className="editing">
                          <input autoFocus value={editCell.isNull ? '' : editCell.value} disabled={editCell.isNull} onChange={e => setEditCell({ ...editCell, value: e.target.value })}
                            onKeyDown={e => { if (e.key === 'Enter') commitCell(); if (e.key === 'Escape') setEditCell(undefined); }} />
                          {columnsMeta.get(c)?.nullable && <label className="check"><input type="checkbox" checked={editCell.isNull} onChange={e => setEditCell({ ...editCell, isNull: e.target.checked })} />NULL</label>}
                          <button className="small" onClick={commitCell}>OK</button>
                        </td>
                      );
                      return <td key={c} className={`${v === null ? 'null' : ''} ${changed ? 'changed' : ''}`}
                        onDoubleClick={() => { if (canEditGrid && !deleted && !meta!.keyColumns.includes(c)) setEditCell({ row: ri, col: c, value: v === null ? '' : String(v), isNull: v === null }); }}>{v === null ? 'NULL' : String(v)}</td>;
                    })}
                  </tr>
                );
              })}</tbody>
            </table>
          </div>
          {pendingCount > 0 && (
            <div className="panel pending">
              <strong>{pendingCount} pending change(s) — not yet sent to the database</strong>
              <pre className="output">{changeList().map(describe).join('\n')}</pre>
              <div className="row"><button onClick={applyPending}>Review &amp; apply in transaction…</button><button className="secondary" onClick={() => setPending(noPending())}>Discard</button></div>
            </div>
          )}
        </>)}

        {tab === 'sql' && <>
          <textarea className="sql" value={sql} onChange={e => setSql(e.target.value)} spellCheck={false} onKeyDown={e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run(); }} aria-label="SQL editor" />
          <div className="row wrap">
            <button onClick={run} disabled={busy}>{busy ? <Spinner label="Running" /> : 'Execute (Ctrl+Enter)'}</button>
            <button className="secondary" disabled={!result?.columns.length} onClick={() => result && exportResult(result, 'query-result')}>Export CSV</button>
            <button className="secondary" onClick={() => aiContext.add('sql', `SQL query (${conn.profile.name})`, sql)}>Attach SQL to AI</button>
            {result && <span className="muted">{result.columns.length ? `${result.rows.length} row(s)${result.truncated ? ' (limited to 5000)' : ''}` : `${result.affectedRows} row(s) affected`} · {result.elapsedMs} ms · {result.risk}</span>}
          </div>
          {result && <ResultGrid result={result} />}
          {history.length > 0 && (
            <details className="history"><summary>Query history ({history.length}) — statements containing credentials are never stored</summary>
              {history.slice(0, 50).map((h, i) => <button key={i} className="link mono" onClick={() => setSql(h.query)}>{h.query}</button>)}
              <button className="secondary small" onClick={async () => { await api.dbClearHistory(); setHistory([]); }}>Clear history</button>
            </details>
          )}
        </>}
        {tab === 'schema' && schema && <><ResultGrid result={schema.columns} /><pre className="output">{schema.createStatement}</pre></>}
      </div>

      {newRow && meta && (
        <Modal title={`Insert row into ${db}.${table}`} onClose={() => setNewRow(undefined)}>
          <p className="muted">Leave a field empty to use the column default (auto-increment keys are generated by the server).</p>
          <div className="grid2">{meta.columns.map(c => (
            <label key={c.name} className="field">{c.name} <span className="muted">{c.columnType}{c.nullable ? '' : ' · required'}{c.autoIncrement ? ' · auto' : ''}</span>
              <input value={newRow[c.name] ?? ''} onChange={e => setNewRow({ ...newRow, [c.name]: e.target.value })} />
            </label>
          ))}</div>
          <div className="modal-actions"><button className="secondary" onClick={() => setNewRow(undefined)}>Cancel</button>
            <button onClick={() => { const values = Object.fromEntries(Object.entries(newRow).filter(([, v]) => v !== '')); if (!Object.keys(values).length) { toast('error', 'Enter at least one value.'); return; } setPending(p => ({ ...p, inserts: [...p.inserts, values] })); setNewRow(undefined); }}>Add to pending changes</button></div>
        </Modal>
      )}
    </section>
  );
}
