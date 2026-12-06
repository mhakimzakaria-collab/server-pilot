// Explicit AI context tray: modules add items only when the user clicks "Attach to AI".
// Nothing is sent anywhere until the user reviews the exact payload in the Assistant and presses Send.
import { useSyncExternalStore } from 'react';

export interface ContextItem { id: number; label: string; content: string; source: string }

let items: ContextItem[] = [];
let seq = 1;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach(l => l());

export const aiContext = {
  add(source: string, label: string, content: string) {
    items = [...items, { id: seq++, source, label, content: content.slice(0, 60000) }];
    emit();
  },
  remove(id: number) { items = items.filter(i => i.id !== id); emit(); },
  clear() { items = []; emit(); },
  get() { return items; },
  subscribe(l: () => void) { listeners.add(l); return () => listeners.delete(l); },
};

export function useAiContext() {
  return useSyncExternalStore(aiContext.subscribe, aiContext.get);
}
