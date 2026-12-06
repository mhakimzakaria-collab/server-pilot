import { useEffect, useState } from 'react';
import { BRAND } from './brand.generated';
import { theme } from './theme';
import { api, type AppError, type ServerProfile } from './api';
import { ConfirmProvider, EnvBadge, Spinner, ToastProvider, useConfirm, useToast } from './components/ui';
import { ProfileEditor } from './components/ProfileEditor';
import { SessionProvider, useSessions } from './state';
import { DashboardPage } from './pages/DashboardPage';
import { TerminalPage } from './pages/TerminalPage';
import { FilesPage } from './pages/FilesPage';
import { ServicesPage } from './pages/ServicesPage';
import { CronPage } from './pages/CronPage';
import { LogsPage } from './pages/LogsPage';
import { DatabasePage } from './pages/DatabasePage';
import { AssistantPage } from './pages/AssistantPage';
import { SettingsPage } from './pages/SettingsPage';
import { AuditPage } from './pages/AuditPage';
import { OPEN_WIZARD_EVENT, WebTrafficPage } from './pages/WebTrafficPage';

export type Page = 'Dashboard' | 'Web Traffic' | 'Terminal' | 'Files' | 'Services' | 'Cron' | 'Logs' | 'Database' | 'Assistant' | 'Audit' | 'Settings';
const NAV: { page: Page; icon: string }[] = [
  { page: 'Dashboard', icon: '◧' }, { page: 'Web Traffic', icon: '≋' }, { page: 'Terminal', icon: '❯' }, { page: 'Files', icon: '⇅' }, { page: 'Services', icon: '⚙' },
  { page: 'Cron', icon: '⏱' }, { page: 'Logs', icon: '☰' }, { page: 'Database', icon: '⛁' }, { page: 'Assistant', icon: '✦' },
  { page: 'Audit', icon: '⎙' }, { page: 'Settings', icon: '⚑' },
];

function Sidebar({ page, setPage }: { page: Page; setPage: (p: Page) => void }) {
  const { profiles, sessions, active, setActive, connect, disconnect, connecting, reloadProfiles } = useSessions();
  const toast = useToast();
  const confirm = useConfirm();
  const [editing, setEditing] = useState<ServerProfile | 'new'>();

  const remove = async (p: ServerProfile) => {
    if (!(await confirm({ title: `Delete profile ${p.name}?`, body: 'The profile and its stored credentials are removed. Pinned host keys are kept.', danger: true }))) return;
    try { await api.deleteProfile(p.id); reloadProfiles(); } catch (e) { toast('error', (e as AppError).message); }
  };

  return (
    <aside className="sidebar">
      <div className="brand" aria-label={BRAND.displayName}>{BRAND.wordmark.primary}<span>{BRAND.wordmark.accent}</span><small>{BRAND.wordmark.tagline}</small></div>
      <div className="side-section">
        <div className="side-head"><span>Servers</span><button className="icon" title="New server profile" aria-label="New server profile" onClick={() => setEditing('new')}>＋</button></div>
        {profiles.length === 0 && <button className="secondary small" onClick={() => setEditing('new')}>Add your first server</button>}
        {profiles.map(p => {
          const session = sessions.find(s => s.profileId === p.id);
          return (
            <div key={p.id} className={`server ${session && active?.sessionId === session.sessionId ? 'active' : ''}`}>
              <button className="server-main" onClick={() => (session ? setActive(session.sessionId) : undefined)} title={`${p.username}@${p.host}:${p.port}`}>
                <span className={session ? 'ok' : 'muted'}>●</span>
                <span className="server-name">{p.name}</span>
                <EnvBadge env={p.environment} />
              </button>
              <div className="server-actions">
                {connecting === p.id ? <Spinner /> : session
                  ? <button className="secondary small" onClick={() => disconnect(session.sessionId)}>Disconnect</button>
                  : <button className="small" disabled={!!connecting} onClick={async () => { if (await connect(p.id)) setPage(page === 'Settings' || page === 'Audit' ? 'Terminal' : page); }}>Connect</button>}
                <button className="icon" title="Web monitor" aria-label={`Web monitor for ${p.name}`} onClick={() => { setPage('Web Traffic'); setTimeout(() => window.dispatchEvent(new CustomEvent(OPEN_WIZARD_EVENT, { detail: { profileId: p.id } })), 50); }}>≋</button>
                <button className="icon" title="Edit" aria-label={`Edit ${p.name}`} onClick={() => setEditing(p)}>✎</button>
                <button className="icon" title="Delete" aria-label={`Delete ${p.name}`} disabled={!!session} onClick={() => remove(p)}>🗑</button>
              </div>
            </div>
          );
        })}
      </div>
      <nav>
        {NAV.map(n => <button key={n.page} className={page === n.page ? 'selected' : ''} onClick={() => setPage(n.page)}><span className="nav-icon">{n.icon}</span>{n.page}</button>)}
      </nav>
      <div className="sidebar-foot">{sessions.length} active session{sessions.length === 1 ? '' : 's'}</div>
      {editing && <ProfileEditor profile={editing === 'new' ? undefined : editing} onClose={() => setEditing(undefined)} onSaved={() => { setEditing(undefined); reloadProfiles(); }} />}
    </aside>
  );
}

function Shell() {
  const [page, setPage] = useState<Page>('Dashboard');
  const { active, activeProfile } = useSessions();
  const prod = activeProfile?.environment === 'production';
  return (
    <main className="app">
      <Sidebar page={page} setPage={setPage} />
      <div className="workspace">
        <header className={prod ? 'prod' : ''}>
          <div><strong>{page}</strong>{active && <span className="crumb"> / {active.username}@{active.host}:{active.port}</span>}</div>
          <div className="row">{activeProfile && <EnvBadge env={activeProfile.environment} />}<span className={active ? 'ok' : 'muted'}>{active ? '● SSH connected · host key verified' : '○ Not connected'}</span></div>
        </header>
        <div className="content">
          <TerminalPage visible={page === 'Terminal'} />
          {page === 'Dashboard' && <DashboardPage />}
          {page === 'Web Traffic' && <WebTrafficPage />}
          {page === 'Files' && <FilesPage />}
          {page === 'Services' && <ServicesPage />}
          {page === 'Cron' && <CronPage />}
          {page === 'Logs' && <LogsPage />}
          {page === 'Database' && <DatabasePage />}
          {page === 'Assistant' && <AssistantPage onOpenSettings={() => setPage('Settings')} />}
          {page === 'Audit' && <AuditPage />}
          {page === 'Settings' && <SettingsPage />}
        </div>
      </div>
    </main>
  );
}

export function App() {
  // The backend settings are authoritative for the theme; the first frame already used the cached value.
  useEffect(() => { api.settings().then(s => theme.init(s.theme)).catch(() => {}); }, []);
  return (
    <ToastProvider>
      <ConfirmProvider>
        <SessionProvider>
          <Shell />
        </SessionProvider>
      </ConfirmProvider>
    </ToastProvider>
  );
}
