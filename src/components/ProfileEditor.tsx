import { useEffect, useState } from 'react';
import { api, type AppError, type ServerProfile } from '../api';
import { ErrorBox, Modal } from './ui';

const blank: ServerProfile = { id: '', name: '', host: '', port: 22, username: '', authMethod: 'password', privateKeyPath: '', environment: 'production', notes: '' };

/** Profile editor. The password field is write-only: it is sent once to the backend (Windows Credential Manager) and never displayed or persisted by the UI. */
export function ProfileEditor({ profile, onSaved, onClose }: { profile?: ServerProfile; onSaved: (p: ServerProfile) => void; onClose: () => void }) {
  const [form, setForm] = useState<ServerProfile>(profile ?? blank);
  const [secret, setSecret] = useState('');
  const [sudoSecret, setSudoSecret] = useState('');
  const [stored, setStored] = useState<{ password: boolean; keyPassphrase: boolean; sudoPassword: boolean }>();
  const [error, setError] = useState<AppError>();
  const [saving, setSaving] = useState(false);

  useEffect(() => { if (profile?.id) api.credentialStatus(profile.id).then(setStored).catch(() => {}); }, [profile?.id]);
  const set = <K extends keyof ServerProfile>(k: K, v: ServerProfile[K]) => setForm(f => ({ ...f, [k]: v }));

  const save = async () => {
    setSaving(true); setError(undefined);
    try {
      const saved = await api.saveProfile(form, form.authMethod === 'password' ? secret : undefined, form.authMethod === 'private_key' ? secret : undefined, sudoSecret);
      setSecret(''); setSudoSecret('');
      onSaved(saved);
    } catch (e) { setError(e as AppError); } finally { setSaving(false); }
  };

  const hasStored = form.authMethod === 'password' ? stored?.password : stored?.keyPassphrase;
  return (
    <Modal title={profile ? `Edit ${profile.name}` : 'New server profile'} onClose={onClose}>
      <form onSubmit={e => { e.preventDefault(); save(); }} autoComplete="off">
        <div className="grid2">
          <label className="field">Name<input value={form.name} onChange={e => set('name', e.target.value)} placeholder="web-01" required /></label>
          <label className="field">Environment
            <select value={form.environment} onChange={e => set('environment', e.target.value as ServerProfile['environment'])}>
              <option value="production">Production</option><option value="staging">Staging</option>
              <option value="development">Development</option><option value="test">Test</option>
            </select>
          </label>
          <label className="field">Host<input value={form.host} onChange={e => set('host', e.target.value)} placeholder="203.0.113.10 or server.example.com" required /></label>
          <label className="field">Port<input type="number" min={1} max={65535} value={form.port} onChange={e => set('port', Number(e.target.value))} required /></label>
          <label className="field">Username<input value={form.username} onChange={e => set('username', e.target.value)} required /></label>
          <label className="field">Authentication
            <select value={form.authMethod} onChange={e => { set('authMethod', e.target.value as ServerProfile['authMethod']); setSecret(''); }}>
              <option value="password">Password</option><option value="private_key">Private key file</option>
            </select>
          </label>
        </div>
        {form.authMethod === 'private_key' && (
          <label className="field">Private key path (OpenSSH format)
            <input value={form.privateKeyPath ?? ''} onChange={e => set('privateKeyPath', e.target.value)} placeholder="C:\Users\you\.ssh\id_ed25519" required />
          </label>
        )}
        <label className="field">{form.authMethod === 'password' ? 'Password' : 'Key passphrase (optional)'}
          <input type="password" value={secret} onChange={e => setSecret(e.target.value)} autoComplete="new-password"
            placeholder={hasStored ? 'Stored in Windows Credential Manager (leave blank to keep)' : 'Stored only in Windows Credential Manager'} />
        </label>
        <label className="field">sudo password (optional; used only when you choose "sudo with password")
          <input type="password" value={sudoSecret} onChange={e => setSudoSecret(e.target.value)} autoComplete="new-password"
            placeholder={stored?.sudoPassword ? 'Stored in Windows Credential Manager (leave blank to keep)' : form.authMethod === 'password' ? 'Leave blank to use the SSH password for sudo' : 'Stored only in Windows Credential Manager'} />
        </label>
        <label className="field">Notes<textarea value={form.notes} onChange={e => set('notes', e.target.value)} rows={2} /></label>
        <p className="muted">Profiles are saved locally without secrets. Secrets go to Windows Credential Manager and are never shown again.</p>
        <ErrorBox error={error} />
        <div className="modal-actions">
          <button type="button" className="secondary" onClick={onClose}>Cancel</button>
          <button type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save profile'}</button>
        </div>
      </form>
    </Modal>
  );
}
