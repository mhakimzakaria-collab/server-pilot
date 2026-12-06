// Appearance: Light / Dark / System. The authoritative preference lives in the backend settings
// (settings.json, field `theme`); localStorage keeps a copy ONLY so public/theme-init.js can paint the first
// frame correctly. Switching themes changes CSS tokens and xterm options; it never remounts terminals or
// touches SSH sessions.
import { useSyncExternalStore } from 'react';
import type { ITheme } from '@xterm/xterm';

export type ThemePref = 'light' | 'dark' | 'system';
export type ResolvedTheme = 'light' | 'dark';

const CACHE_KEY = 'sp-theme';
const media = typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
let pref: ThemePref = readCache();
const listeners = new Set<() => void>();

function readCache(): ThemePref {
  try {
    const v = localStorage.getItem(CACHE_KEY);
    return v === 'light' || v === 'dark' || v === 'system' ? v : 'system';
  } catch { return 'system'; }
}

export function resolve(p: ThemePref, systemDark = media?.matches ?? true): ResolvedTheme {
  return p === 'system' ? (systemDark ? 'dark' : 'light') : p;
}

function apply() {
  const r = resolve(pref);
  const el = document.documentElement;
  el.setAttribute('data-theme', r);
  el.setAttribute('data-theme-pref', pref);
  el.style.colorScheme = r;
  listeners.forEach(l => l());
}

media?.addEventListener?.('change', () => { if (pref === 'system') apply(); });

let snapshot = { pref, resolved: resolve(pref) };
function getSnapshot() {
  const resolved = resolve(pref);
  if (snapshot.pref !== pref || snapshot.resolved !== resolved) snapshot = { pref, resolved };
  return snapshot;
}

export const theme = {
  get: () => pref,
  set(p: ThemePref) {
    pref = p;
    try { localStorage.setItem(CACHE_KEY, p); } catch { /* cache only */ }
    apply();
  },
  /** Called once at startup with the backend value (authoritative). */
  init(p: string | undefined | null) {
    const v: ThemePref = p === 'light' || p === 'dark' || p === 'system' ? p : 'system';
    if (v !== pref || document.documentElement.getAttribute('data-theme') !== resolve(v)) theme.set(v);
  },
  subscribe(l: () => void) { listeners.add(l); return () => { listeners.delete(l); }; },
};

export function useTheme() {
  return useSyncExternalStore(theme.subscribe, getSnapshot);
}

export function terminalTheme(t: ResolvedTheme): ITheme {
  return t === 'dark'
    ? { background: '#0a0f1c', foreground: '#d6e4f0', cursor: '#48d6ab', cursorAccent: '#0a0f1c', selectionBackground: '#2a4b74' }
    : {
        background: '#fbfcfe', foreground: '#1a2233', cursor: '#1f6fe5', cursorAccent: '#fbfcfe', selectionBackground: '#c7dbff',
        black: '#1a2233', red: '#c42840', green: '#0f7a52', yellow: '#8f6200', blue: '#1f5fd0', magenta: '#8a3fc7', cyan: '#0b7a8a', white: '#5a6982',
        brightBlack: '#4a5870', brightRed: '#d63a52', brightGreen: '#12945f', brightYellow: '#a87400', brightBlue: '#2f74e8', brightMagenta: '#9c52d6', brightCyan: '#13909f', brightWhite: '#34425a',
      };
}
