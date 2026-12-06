import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';

export interface Column<T> {
  key: string;
  header: string;
  width?: number;
  render?: (row: T) => ReactNode;
  /** Value used for sorting (and default rendering). */
  value?: (row: T) => string | number | null | undefined;
  className?: string;
  sortable?: boolean;
}

/** Sortable, paginated table with resizable columns and keyboard-accessible headers. */
export function DataTable<T>({
  columns, rows, rowKey, pageSize = 100, onRowClick, selectedKey, empty, rowClassName, initialSort, dense,
}: {
  columns: Column<T>[]; rows: T[]; rowKey: (row: T, index: number) => string; pageSize?: number;
  onRowClick?: (row: T) => void; selectedKey?: string; empty?: ReactNode; rowClassName?: (row: T) => string;
  initialSort?: { key: string; dir: 'asc' | 'desc' }; dense?: boolean;
}) {
  const [sort, setSort] = useState(initialSort);
  const [page, setPage] = useState(0);
  const [widths, setWidths] = useState<Record<string, number>>({});
  const drag = useRef<{ key: string; startX: number; startW: number }>(undefined);

  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find(c => c.key === sort.key);
    if (!col?.value) return rows;
    const v = col.value;
    return [...rows].sort((a, b) => {
      const x = v(a), y = v(b);
      const r = x == null ? -1 : y == null ? 1 : typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
      return sort.dir === 'asc' ? r : -r;
    });
  }, [rows, sort, columns]);

  const pages = Math.max(1, Math.ceil(sorted.length / pageSize));
  useEffect(() => { if (page >= pages) setPage(0); }, [pages, page]);
  const visible = sorted.slice(page * pageSize, page * pageSize + pageSize);

  useEffect(() => {
    const move = (e: MouseEvent) => {
      if (!drag.current) return;
      const w = Math.max(50, drag.current.startW + e.clientX - drag.current.startX);
      setWidths(prev => ({ ...prev, [drag.current!.key]: w }));
    };
    const up = () => { drag.current = undefined; document.body.classList.remove('col-resizing'); };
    window.addEventListener('mousemove', move);
    window.addEventListener('mouseup', up);
    return () => { window.removeEventListener('mousemove', move); window.removeEventListener('mouseup', up); };
  }, []);

  const toggleSort = (key: string) => setSort(s => (s?.key === key ? (s.dir === 'asc' ? { key, dir: 'desc' } : undefined) : { key, dir: 'asc' }));

  return (
    <div className="dt">
      <div className="dt-scroll">
        <table className={`dt-table ${dense ? 'dense' : ''}`}>
          <colgroup>{columns.map(c => <col key={c.key} style={{ width: widths[c.key] ?? c.width }} />)}</colgroup>
          <thead>
            <tr>
              {columns.map(c => {
                const sortable = c.sortable !== false && !!c.value;
                const active = sort?.key === c.key;
                return (
                  <th key={c.key} className={c.className} aria-sort={active ? (sort!.dir === 'asc' ? 'ascending' : 'descending') : 'none'}>
                    {sortable ? (
                      <button className="th-btn" onClick={() => toggleSort(c.key)}>{c.header}<span className="sort-ind">{active ? (sort!.dir === 'asc' ? '▲' : '▼') : ''}</span></button>
                    ) : c.header}
                    <span className="col-resize" role="separator" aria-label={`Resize ${c.header}`}
                      onMouseDown={e => { const th = (e.target as HTMLElement).parentElement!; drag.current = { key: c.key, startX: e.clientX, startW: th.getBoundingClientRect().width }; document.body.classList.add('col-resizing'); e.preventDefault(); }} />
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {visible.map((r, i) => {
              const k = rowKey(r, page * pageSize + i);
              return (
                <tr key={k} className={`${selectedKey === k ? 'sel' : ''} ${rowClassName?.(r) ?? ''}`} onClick={onRowClick ? () => onRowClick(r) : undefined}
                  tabIndex={onRowClick ? 0 : undefined} onKeyDown={onRowClick ? e => { if (e.key === 'Enter') onRowClick(r); } : undefined}>
                  {columns.map(c => <td key={c.key} className={c.className}>{c.render ? c.render(r) : String(c.value?.(r) ?? '')}</td>)}
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 && <div className="dt-empty">{empty ?? 'No rows'}</div>}
      </div>
      {pages > 1 && (
        <div className="dt-pager">
          <button className="secondary small" disabled={page === 0} onClick={() => setPage(0)} aria-label="First page">«</button>
          <button className="secondary small" disabled={page === 0} onClick={() => setPage(p => p - 1)}>Prev</button>
          <span className="muted">Page {page + 1} / {pages} · {sorted.length.toLocaleString()} rows</span>
          <button className="secondary small" disabled={page >= pages - 1} onClick={() => setPage(p => p + 1)}>Next</button>
          <button className="secondary small" disabled={page >= pages - 1} onClick={() => setPage(pages - 1)} aria-label="Last page">»</button>
        </div>
      )}
    </div>
  );
}

export function ExportMenu({ items, label = 'Export', disabled }: { items: { label: string; onClick: () => void; disabled?: boolean }[]; label?: string; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    window.addEventListener('mousedown', close);
    return () => window.removeEventListener('mousedown', close);
  }, []);
  return (
    <div className="menu" ref={ref}>
      <button className="secondary" disabled={disabled} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(o => !o)}>{label} ▾</button>
      {open && (
        <div className="menu-list" role="menu">
          {items.map(i => <button key={i.label} role="menuitem" disabled={i.disabled} onClick={() => { setOpen(false); i.onClick(); }}>{i.label}</button>)}
        </div>
      )}
    </div>
  );
}

export function Skeleton({ rows = 6 }: { rows?: number }) {
  return <div className="skeleton" aria-busy="true" aria-label="Loading">{Array.from({ length: rows }, (_, i) => <div key={i} className="sk-line" style={{ width: `${70 + ((i * 37) % 30)}%` }} />)}</div>;
}

export function ModeBadge({ writable, label }: { writable: boolean; label?: string }) {
  return <span className={`mode-badge ${writable ? 'rw' : 'ro'}`}>{writable ? '✎ ' : '🔒 '}{label ?? (writable ? 'Editable' : 'Read-only')}</span>;
}
