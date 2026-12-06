import { useCallback, useEffect, useState } from 'react';
import { api, type AppError, type ProviderConfig, type ProviderKind, type ProvidersView } from '../api';
import { ErrorBox, Modal, Spinner, useConfirm, useToast } from './ui';

const KINDS: { kind: ProviderKind; label: string; endpointHint: string; keyLabel: string; modelHint: string }[] = [
  { kind: 'openai', label: 'OpenAI API', endpointHint: 'Default https://api.openai.com/v1', keyLabel: 'OpenAI API key', modelHint: 'model ID from your OpenAI account' },
  { kind: 'anthropic', label: 'Anthropic API', endpointHint: 'Default https://api.anthropic.com', keyLabel: 'Anthropic API key', modelHint: 'e.g. claude-opus-5-5' },
  { kind: 'gemini', label: 'Google Gemini API', endpointHint: 'Default https://generativelanguage.googleapis.com/v1beta', keyLabel: 'Gemini API key', modelHint: 'model ID from Google AI Studio' },
  { kind: 'openai_compatible', label: 'OpenAI-compatible endpoint', endpointHint: 'Required, e.g. https://llm.internal.example/v1 (http only for localhost)', keyLabel: 'API key / bearer token (optional)', modelHint: 'model name served by the endpoint' },
  { kind: 'ollama', label: 'Local Ollama', endpointHint: 'Default http://localhost:11434', keyLabel: 'not used', modelHint: 'e.g. llama3:8b (as listed by ollama list)' },
];
export const kindLabel = (k: ProviderKind) => KINDS.find(x => x.kind === k)?.label ?? k;

const blank = (kind: ProviderKind): ProviderConfig => ({ id: '', name: kindLabel(kind), kind, endpoint: '', model: '', enabled: true, maxTokens: 4096, timeoutSecs: 180, temperature: null });

function ProviderEditor({ initial, hasKey, onClose, onSaved }: { initial: ProviderConfig; hasKey: boolean; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const [p, setP] = useState(initial);
  const [key, setKey] = useState('');
  const [models, setModels] = useState<string[]>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<AppError>();
  const meta = KINDS.find(k => k.kind === p.kind)!;
  const set = <K extends keyof ProviderConfig>(k: K, v: ProviderConfig[K]) => setP(x => ({ ...x, [k]: v }));
  const save = async (thenTest = false) => {
    setBusy(true); setError(undefined);
    try {
      const saved = await api.aiSaveProvider({ ...p, endpoint: p.endpoint || null, temperature: p.temperature ?? null }, key);
      setKey(''); setP(saved);
      if (thenTest) {
        const list = await api.aiTestProvider(saved.id);
        setModels(list);
        toast('success', `Connected to ${saved.name}: ${list.length} model(s) available.`);
      } else { onSaved(); }
    } catch (e) { setError(e as AppError); } finally { setBusy(false); }
  };
  return (
    <Modal title={initial.id ? `Edit ${initial.name}` : 'Add AI provider'} onClose={() => { onSaved(); onClose(); }}>
      <div className="grid2">
        <label className="field">Provider type
          <select value={p.kind} disabled={!!initial.id} onChange={e => { const k = e.target.value as ProviderKind; setP({ ...blank(k), id: p.id }); }}>
            {KINDS.map(k => <option key={k.kind} value={k.kind}>{k.label}</option>)}
          </select>
        </label>
        <label className="field">Display name<input value={p.name} onChange={e => set('name', e.target.value)} /></label>
        <label className="field">Endpoint <span className="muted">{meta.endpointHint}</span><input value={p.endpoint ?? ''} onChange={e => set('endpoint', e.target.value)} placeholder={meta.endpointHint} /></label>
        <label className="field">Model ID <span className="muted">{meta.modelHint}</span>
          <input list="ai-models" value={p.model} onChange={e => set('model', e.target.value)} placeholder="enter or discover" />
          <datalist id="ai-models">{models?.map(m => <option key={m} value={m} />)}</datalist>
        </label>
        {p.kind !== 'ollama' && <label className="field">{meta.keyLabel}<input type="password" value={key} onChange={e => setKey(e.target.value)} autoComplete="new-password" placeholder={hasKey ? 'Stored in Windows Credential Manager (leave blank to keep)' : 'Stored only in Windows Credential Manager'} /></label>}
        <label className="field">Max output tokens<input type="number" min={1} max={200000} value={p.maxTokens} onChange={e => set('maxTokens', Number(e.target.value))} /></label>
        <label className="field">Timeout (seconds)<input type="number" min={5} max={1800} value={p.timeoutSecs} onChange={e => set('timeoutSecs', Number(e.target.value))} /></label>
        <label className="field">Temperature (optional)<input type="number" step="0.1" min={0} max={2} value={p.temperature ?? ''} onChange={e => set('temperature', e.target.value === '' ? null : Number(e.target.value))} placeholder="provider default" /></label>
        <label className="check"><input type="checkbox" checked={p.enabled} onChange={e => set('enabled', e.target.checked)} /> Enabled</label>
      </div>
      <p className="muted">API access is billed and authorised separately from consumer chat subscriptions (ChatGPT Plus, Claude Pro, Gemini Advanced do not include API keys). The connection test lists models and does not generate text.</p>
      {models && <p className="ok">Connection OK · {models.length} model(s) discovered{models.length ? ' — pick one from the Model ID suggestions.' : '.'}</p>}
      <ErrorBox error={error} />
      <div className="modal-actions">
        <button className="secondary" onClick={() => save(true)} disabled={busy || !p.model}>{busy ? <Spinner /> : 'Save & test connection'}</button>
        <button onClick={async () => { await save(false); onClose(); }} disabled={busy || !p.model}>Save</button>
      </div>
    </Modal>
  );
}

export function AiProvidersPanel() {
  const toast = useToast();
  const confirm = useConfirm();
  const [view, setView] = useState<ProvidersView>();
  const [editing, setEditing] = useState<ProviderConfig>();
  const [testing, setTesting] = useState<string>();
  const load = useCallback(() => api.aiProviders().then(setView).catch(e => toast('error', (e as AppError).message)), [toast]);
  useEffect(() => { load(); }, [load]);
  const test = async (p: ProviderConfig) => {
    setTesting(p.id);
    try { const m = await api.aiTestProvider(p.id); toast('success', `${p.name}: connection OK, ${m.length} model(s) listed.`); } catch (e) { toast('error', (e as AppError).message); } finally { setTesting(undefined); }
  };
  if (!view) return <Spinner />;
  return (
    <div>
      <div className="row wrap">
        <select aria-label="Add provider type" defaultValue="" onChange={e => { if (e.target.value) setEditing(blank(e.target.value as ProviderKind)); e.target.value = ''; }}>
          <option value="">+ Add provider…</option>{KINDS.map(k => <option key={k.kind} value={k.kind}>{k.label}</option>)}
        </select>
      </div>
      {view.providers.length === 0 ? <p className="muted">No providers configured.</p> : (
        <table>
          <thead><tr><th>Active</th><th>Name</th><th>Type</th><th>Model</th><th>Key</th><th>Status</th><th /></tr></thead>
          <tbody>{view.providers.map(p => (
            <tr key={p.id}>
              <td><input type="radio" name="active-provider" aria-label={`Use ${p.name}`} checked={view.active === p.id} onChange={async () => { await api.aiSetActive(p.id); load(); }} /></td>
              <td>{p.name}</td><td>{kindLabel(p.kind)}</td><td className="mono">{p.model}</td>
              <td>{p.kind === 'ollama' ? '—' : view.keys[p.id] ? <span className="ok">stored</span> : <span className="warn">{p.kind === 'openai_compatible' ? 'none' : 'missing'}</span>}</td>
              <td>{p.enabled ? <span className="ok">enabled</span> : <span className="muted">disabled</span>}</td>
              <td className="actions-cell">
                <button className="secondary small" disabled={testing === p.id} onClick={() => test(p)}>{testing === p.id ? <Spinner /> : 'Test'}</button>
                <button className="secondary small" onClick={() => setEditing(p)}>Edit</button>
                <button className="danger small" onClick={async () => { if (await confirm({ title: `Remove ${p.name}?`, body: 'The configuration and its stored API key are deleted.', danger: true })) { await api.aiDeleteProvider(p.id); load(); } }}>Remove</button>
              </td>
            </tr>))}</tbody>
        </table>
      )}
      {editing && <ProviderEditor initial={editing} hasKey={!!view.keys[editing.id]} onClose={() => setEditing(undefined)} onSaved={load} />}
    </div>
  );
}
