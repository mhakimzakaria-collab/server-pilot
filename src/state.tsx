import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { api, type AppError, type PendingTrust, type ServerProfile, type SessionInfo } from './api';
import { Modal, useTauriEvent, useToast } from './components/ui';

interface Ctx {
  profiles: ServerProfile[];
  reloadProfiles: () => Promise<void>;
  sessions: SessionInfo[];
  active?: SessionInfo;
  activeProfile?: ServerProfile;
  setActive: (sessionId?: string) => void;
  connect: (profileId: string) => Promise<SessionInfo | undefined>;
  disconnect: (sessionId: string) => Promise<void>;
  connecting?: string;
}

const SessionCtx = createContext<Ctx>(null as unknown as Ctx);
export const useSessions = () => useContext(SessionCtx);

export function SessionProvider({ children }: { children: ReactNode }) {
  const toast = useToast();
  const [profiles, setProfiles] = useState<ServerProfile[]>([]);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [activeId, setActiveId] = useState<string>();
  const [connecting, setConnecting] = useState<string>();
  const [trust, setTrust] = useState<{ pending: PendingTrust; resolve: (ok: boolean) => void }>();
  const [mismatch, setMismatch] = useState<{ profile: ServerProfile; details: any }>();

  const reloadProfiles = useCallback(async () => {
    try { setProfiles(await api.listProfiles()); } catch (e) { toast('error', (e as AppError).message); }
  }, [toast]);
  useEffect(() => { reloadProfiles(); api.sessions().then(setSessions).catch(() => {}); }, [reloadProfiles]);

  useTauriEvent<{ sessionId: string }>('ssh-session-closed', e => {
    setSessions(list => {
      const gone = list.find(s => s.sessionId === e.payload.sessionId);
      if (gone) toast('error', `Connection to ${gone.host} was lost.`);
      return list.filter(s => s.sessionId !== e.payload.sessionId);
    });
    setActiveId(id => (id === e.payload.sessionId ? undefined : id));
  });

  const askTrust = (pending: PendingTrust) => new Promise<boolean>(resolve => setTrust({ pending, resolve }));

  const connect = useCallback(async (profileId: string): Promise<SessionInfo | undefined> => {
    const profile = profiles.find(p => p.id === profileId);
    if (!profile) return;
    setConnecting(profileId);
    try {
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const info = await api.connect(profileId);
          setSessions(s => [...s, info]);
          setActiveId(info.sessionId);
          toast('success', `Connected to ${profile.name}`);
          return info;
        } catch (raw) {
          const e = raw as AppError;
          if (e.code === 'host_key_unknown' && attempt === 0 && e.details?.requestId) {
            const ok = await askTrust(e.details as PendingTrust);
            if (!ok) { await api.cancelTrust(e.details.requestId).catch(() => {}); toast('info', 'Connection cancelled; host key was not trusted.'); return; }
            await api.approveTrust(e.details.requestId);
            continue;
          }
          if (e.code === 'host_key_mismatch') { setMismatch({ profile, details: e.details }); return; }
          toast('error', e.message);
          return;
        }
      }
    } finally {
      setConnecting(undefined);
    }
  }, [profiles, toast]);

  const disconnect = useCallback(async (sessionId: string) => {
    try { await api.disconnect(sessionId); } catch (e) { toast('error', (e as AppError).message); }
    setSessions(s => s.filter(x => x.sessionId !== sessionId));
    setActiveId(id => (id === sessionId ? undefined : id));
  }, [toast]);

  const active = sessions.find(s => s.sessionId === activeId) ?? (activeId ? undefined : sessions[0]);
  const activeProfile = active ? profiles.find(p => p.id === active.profileId) : undefined;

  return (
    <SessionCtx.Provider value={{ profiles, reloadProfiles, sessions, active, activeProfile, setActive: setActiveId, connect, disconnect, connecting }}>
      {children}
      {trust && <HostKeyDialog pending={trust.pending} onResult={ok => { trust.resolve(ok); setTrust(undefined); }} />}
      {mismatch && <MismatchDialog profile={mismatch.profile} details={mismatch.details} onClose={() => setMismatch(undefined)} />}
    </SessionCtx.Provider>
  );
}

export function HostKeyDialog({ pending, onResult }: { pending: PendingTrust; onResult: (ok: boolean) => void }) {
  return (
    <Modal title="Verify server identity" onClose={() => onResult(false)}>
      <p>This is the first connection to <strong>{pending.host}:{pending.port}</strong>. ServerPilot has not seen this server's host key before.</p>
      <p>Compare the fingerprint below with the one shown on the server (<code>ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub</code>) or provided by your administrator. Only trust it if it matches exactly.</p>
      <dl className="fingerprint">
        <dt>Algorithm</dt><dd>{pending.algorithm}</dd>
        <dt>SHA-256 fingerprint</dt><dd><code data-testid="fingerprint">{pending.fingerprintSha256}</code></dd>
      </dl>
      <p className="muted">No credentials have been sent. Trusting pins this key; any future change will be blocked.</p>
      <div className="modal-actions">
        <button className="secondary" onClick={() => onResult(false)}>Cancel</button>
        <button onClick={() => onResult(true)}>Trust and connect</button>
      </div>
    </Modal>
  );
}

function MismatchDialog({ profile, details, onClose }: { profile: ServerProfile; details: any; onClose: () => void }) {
  return (
    <Modal title="Host key mismatch: connection blocked" onClose={onClose} tone="danger">
      <p><strong>{profile.host}:{profile.port}</strong> presented a different host key than the one pinned for it. The connection was refused before any credentials were sent.</p>
      <p>This can mean a man-in-the-middle attack, or the server was reinstalled or its keys were rotated.</p>
      <dl className="fingerprint">
        <dt>Pinned</dt><dd><code>{details?.expected?.algorithm} {details?.expected?.fingerprint_sha256}</code></dd>
        <dt>Presented</dt><dd><code>{details?.observed?.algorithm} {details?.observed?.fingerprint_sha256}</code></dd>
      </dl>
      <p className="muted">If you have verified through a trusted channel that the key legitimately changed, remove the old pin under Settings → Known hosts and connect again to review the new fingerprint.</p>
      <div className="modal-actions"><button onClick={onClose}>Close</button></div>
    </Modal>
  );
}
