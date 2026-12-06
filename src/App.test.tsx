// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const invoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({ invoke: (cmd: string, args?: unknown) => invoke(cmd, args) }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));

import { App } from './App';
import { ConfirmDialog } from './components/ui';
import { HostKeyDialog } from './state';

const profile = { id: 'srv-1', name: 'web-01', host: 'web.example.test', port: 22, username: 'admin', authMethod: 'password', privateKeyPath: null, environment: 'production', notes: '' };
const pending = { requestId: 'trust-abc', host: 'web.example.test', port: 22, algorithm: 'ssh-ed25519', fingerprintSha256: 'SHA256:QmFzZTY0Rmlu' };
const session = { sessionId: 'ssh-1', profileId: 'srv-1', host: 'web.example.test', port: 22, username: 'admin', environment: 'production', connectedAt: 1 };

function backend(overrides: Record<string, (args: any) => unknown> = {}) {
  invoke.mockImplementation(async (cmd: string, args: any) => {
    if (overrides[cmd]) return overrides[cmd](args);
    switch (cmd) {
      case 'list_profiles': return [profile];
      case 'list_sessions': return [];
      case 'server_dashboard': throw { code: 'unsupported', message: 'not in test' };
      default: return null;
    }
  });
}

beforeEach(() => { invoke.mockReset(); (globalThis as any).ResizeObserver = class { observe() {} disconnect() {} }; });
afterEach(cleanup);

describe('connection workflow', () => {
  it('shows the backend fingerprint, requires explicit trust, then connects', async () => {
    let attempts = 0;
    backend({
      connect_profile: () => { attempts++; if (attempts === 1) throw { code: 'host_key_unknown', message: 'first use', details: pending }; return session; },
      approve_pending_host_trust: () => ({ hostId: 'web.example.test:22', algorithm: 'ssh-ed25519', fingerprintSha256: pending.fingerprintSha256 }),
    });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Connect' }));
    expect(await screen.findByTestId('fingerprint')).toHaveProperty('textContent', pending.fingerprintSha256);
    expect(invoke).not.toHaveBeenCalledWith('approve_pending_host_trust', expect.anything());
    fireEvent.click(screen.getByRole('button', { name: 'Trust and connect' }));
    await waitFor(() => expect(invoke).toHaveBeenCalledWith('approve_pending_host_trust', { requestId: 'trust-abc' }));
    await waitFor(() => expect(attempts).toBe(2));
    expect(await screen.findByRole('button', { name: 'Disconnect' })).toBeTruthy();
    // The renderer never sends a fingerprint or key material for pinning — only the opaque request id.
    const approveCall = invoke.mock.calls.find(c => c[0] === 'approve_pending_host_trust')!;
    expect(Object.keys(approveCall[1])).toEqual(['requestId']);
  });

  it('cancel does not pin and does not retry', async () => {
    let attempts = 0;
    backend({ connect_profile: () => { attempts++; throw { code: 'host_key_unknown', message: 'first use', details: pending }; } });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Connect' }));
    await screen.findByTestId('fingerprint');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(invoke).toHaveBeenCalledWith('cancel_pending_host_trust', { requestId: 'trust-abc' }));
    expect(invoke).not.toHaveBeenCalledWith('approve_pending_host_trust', expect.anything());
    expect(attempts).toBe(1);
  });

  it('host key mismatch is shown as blocked with no way to continue', async () => {
    backend({ connect_profile: () => { throw { code: 'host_key_mismatch', message: 'mismatch', details: { expected: { algorithm: 'ssh-ed25519', fingerprint_sha256: 'SHA256:old' }, observed: { algorithm: 'ssh-ed25519', fingerprint_sha256: 'SHA256:new' } } }; } });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Connect' }));
    expect(await screen.findByText(/connection blocked/i)).toBeTruthy();
    expect(screen.getByText(/SHA256:old/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /trust/i })).toBeNull();
    expect(invoke).not.toHaveBeenCalledWith('approve_pending_host_trust', expect.anything());
  });

  it('shows backend errors clearly', async () => {
    backend({ connect_profile: () => { throw { code: 'auth_rejected', message: 'The server rejected the credentials.' }; } });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Connect' }));
    expect(await screen.findByText('The server rejected the credentials.')).toBeTruthy();
  });
});

describe('dialogs', () => {
  it('typed confirmation keeps the action disabled until the exact text is entered', async () => {
    const onResult = vi.fn();
    render(<ConfirmDialog req={{ title: 'Delete?', body: 'x', danger: true, confirmLabel: 'Delete', typeToConfirm: 'delete' }} onResult={onResult} />);
    const button = screen.getByRole('button', { name: 'Delete' }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('confirmation text'), { target: { value: 'delet' } });
    expect(button.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('confirmation text'), { target: { value: 'delete' } });
    expect(button.disabled).toBe(false);
    await act(async () => { fireEvent.click(button); });
    expect(onResult).toHaveBeenCalledWith(true);
  });

  it('host key dialog states no credentials were sent', () => {
    render(<HostKeyDialog pending={pending} onResult={() => {}} />);
    expect(screen.getByText(/No credentials have been sent/)).toBeTruthy();
  });
});

describe('profile editor', () => {
  it('sends the password once to the backend and never to browser storage', async () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    backend({ list_profiles: () => [], save_profile: (a: any) => ({ ...a.profile, id: 'srv-9' }) });
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Add your first server' }));
    fireEvent.change(screen.getByPlaceholderText('web-01'), { target: { value: 'db' } });
    fireEvent.change(screen.getByPlaceholderText(/203.0.113.10/), { target: { value: 'db.example.test' } });
    const inputs = screen.getAllByRole('textbox');
    fireEvent.change(inputs.find(i => (i as HTMLInputElement).value === '' && i.getAttribute('required') !== null)!, { target: { value: 'root' } });
    fireEvent.change(screen.getByPlaceholderText(/Windows Credential Manager/), { target: { value: 's3cret-pw' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save profile' }));
    await waitFor(() => expect(invoke).toHaveBeenCalledWith('save_profile', expect.objectContaining({ password: 's3cret-pw' })));
    const call = invoke.mock.calls.find(c => c[0] === 'save_profile')!;
    expect(JSON.stringify(call[1].profile)).not.toContain('s3cret-pw');
    expect(setItem).not.toHaveBeenCalled();
  });
});
