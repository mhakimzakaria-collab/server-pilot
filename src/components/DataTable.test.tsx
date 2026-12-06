// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { DataTable, ExportMenu } from './DataTable';

afterEach(cleanup);
const rows = Array.from({ length: 250 }, (_, i) => ({ id: i + 1, name: `job-${String(250 - i).padStart(3, '0')}` }));
const cols = [{ key: 'id', header: 'ID', value: (r: { id: number }) => r.id }, { key: 'name', header: 'Name', value: (r: { name: string }) => r.name }];

describe('DataTable', () => {
  it('paginates large tables and sorts by column', () => {
    render(<DataTable columns={cols} rows={rows} rowKey={r => String(r.id)} pageSize={100} />);
    expect(screen.getByText('Page 1 / 3 · 250 rows')).toBeTruthy();
    expect(screen.getAllByRole('row')).toHaveLength(101);
    fireEvent.click(screen.getByRole('button', { name: /Name/ }));
    expect(screen.getAllByRole('row')[1].textContent).toContain('job-001');
    fireEvent.click(screen.getByRole('button', { name: /Name/ }));
    expect(screen.getAllByRole('row')[1].textContent).toContain('job-250');
    fireEvent.click(screen.getByRole('button', { name: 'Last page' }));
    expect(screen.getByText('Page 3 / 3 · 250 rows')).toBeTruthy();
    expect(screen.getAllByRole('row')).toHaveLength(51);
  });
  it('shows an empty state', () => {
    render(<DataTable columns={cols} rows={[]} rowKey={r => String(r.id)} empty="Nothing here" />);
    expect(screen.getByText('Nothing here')).toBeTruthy();
  });
  it('export menu lists scopes and respects disabled items', () => {
    let clicked = '';
    render(<ExportMenu items={[{ label: 'Loaded lines', onClick: () => { clicked = 'loaded'; } }, { label: 'Server search', onClick: () => {}, disabled: true }]} />);
    fireEvent.click(screen.getByRole('button', { name: /Export/ }));
    expect((screen.getByRole('menuitem', { name: 'Server search' }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole('menuitem', { name: 'Loaded lines' }));
    expect(clicked).toBe('loaded');
  });
});
