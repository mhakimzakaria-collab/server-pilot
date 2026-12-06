// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { resolve, terminalTheme, theme } from './theme';

const css = readFileSync(join(__dirname, 'styles.css'), 'utf8');
function tokens(selector: string): Record<string, string> {
  const start = css.indexOf(selector);
  const block = css.slice(start, css.indexOf('}', start));
  return Object.fromEntries([...block.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})/g)].map(m => [m[1], m[2]]));
}
function lum(hex: string) {
  const c = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(v => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
const contrast = (a: string, b: string) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

describe('theme resolution and switching', () => {
  it('resolves system mode from the OS preference', () => {
    expect(resolve('system', true)).toBe('dark');
    expect(resolve('system', false)).toBe('light');
    expect(resolve('light', true)).toBe('light');
    expect(resolve('dark', false)).toBe('dark');
  });
  it('applies data-theme, persists the paint cache and notifies subscribers without reloads', () => {
    const seen = vi.fn();
    const off = theme.subscribe(seen);
    theme.set('light');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(localStorage.getItem('sp-theme')).toBe('light');
    theme.set('dark');
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(document.documentElement.getAttribute('data-theme-pref')).toBe('dark');
    expect(seen).toHaveBeenCalledTimes(2);
    off();
    theme.init('bogus');
    expect(theme.get()).toBe('system');
  });
  it('terminal palettes differ per theme and stay readable', () => {
    const d = terminalTheme('dark'), l = terminalTheme('light');
    expect(d.background).not.toBe(l.background);
    expect(contrast(d.foreground!, d.background!)).toBeGreaterThan(7);
    expect(contrast(l.foreground!, l.background!)).toBeGreaterThan(7);
  });
});

describe('design tokens', () => {
  const dark = tokens(':root {');
  const light = { ...dark, ...tokens(':root[data-theme="light"]') };
  it('light theme overrides every color token', () => {
    const lightOnly = tokens(':root[data-theme="light"]');
    for (const k of Object.keys(dark)) expect(lightOnly[k], `light override for --${k}`).toBeDefined();
  });
  for (const [name, t] of [['dark', dark], ['light', light]] as const) {
    it(`${name} palette meets WCAG contrast for text`, () => {
      for (const bg of ['bg', 'surface', 'surface-2', 'surface-workspace']) {
        expect(contrast(t.text, t[bg]), `text on ${bg}`).toBeGreaterThanOrEqual(7);
        expect(contrast(t.muted, t[bg]), `muted on ${bg}`).toBeGreaterThanOrEqual(4.5);
      }
      expect(contrast(t['text-on-accent'], t.accent), 'button text').toBeGreaterThanOrEqual(4.5);
      expect(contrast(t['btn-secondary-text'], t['btn-secondary']), 'secondary button').toBeGreaterThanOrEqual(4.5);
      expect(contrast(t['warn-text'], t['warn-surface']), 'warning banner').toBeGreaterThanOrEqual(4.5);
      expect(contrast(t['danger-text'], t['danger-surface']), 'error box').toBeGreaterThanOrEqual(4.5);
      for (const s of ['ok', 'warn', 'crit']) expect(contrast(t[s], t.surface), `${s} on surface`).toBeGreaterThanOrEqual(3);
    });
  }
  it('component styles use tokens, not raw colors', () => {
    const afterTokens = css.slice(css.indexOf('}', css.indexOf(':root[data-theme="light"]')) + 1);
    expect(afterTokens.match(/#[0-9a-fA-F]{3,8}\b/g) ?? []).toEqual([]);
  });
});

describe('branding and version consistency', () => {
  const root = join(__dirname, '..');
  it('release metadata validates', () => {
    expect(execFileSync('node', ['scripts/validate-release.mjs'], { cwd: root, encoding: 'utf8' })).toContain('Release validation OK');
  });
  it('a brand file that changes the stable identity is refused before writing anything', () => {
    const brand = JSON.parse(readFileSync(join(root, 'brand/brand.json'), 'utf8'));
    brand.displayName = 'Renamed';
    brand.identity.credentialService = 'Renamed';
    const dir = mkdtempSync(join(tmpdir(), 'brand-'));
    const f = join(dir, 'bad.json');
    writeFileSync(f, JSON.stringify(brand));
    const before = readFileSync(join(root, 'src-tauri/tauri.conf.json'), 'utf8');
    let code = 0;
    try { execFileSync('node', ['scripts/brand.mjs', '--brand', f.replace(root + '\\', '').replace(root + '/', '')], { cwd: root, stdio: 'pipe' }); } catch (e) { code = (e as { status: number }).status; }
    expect(code).toBe(2);
    expect(readFileSync(join(root, 'src-tauri/tauri.conf.json'), 'utf8')).toBe(before);
  });
});
