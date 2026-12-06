import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describeCron, validateCronLine } from './cron';
import { filterByTime, parseLogTime } from './logs';
import { formatBytes, formatMode, toAppError } from '../api';

describe('cron validation', () => {
  it('accepts valid entries and rejects malformed ones', () => {
    expect(validateCronLine('*/5 * * * * /usr/bin/true')).toBeNull();
    expect(validateCronLine('0 2 * * 1-5 /backup.sh')).toBeNull();
    expect(validateCronLine('0 0 1 jan,jul sun echo')).toBeNull();
    expect(validateCronLine('@reboot /start.sh')).toBeNull();
    expect(validateCronLine('61 * * * * x')).toMatch(/minute/);
    expect(validateCronLine('* * * *')).toMatch(/five/);
    expect(validateCronLine('@sometimes x')).toMatch(/Unknown/);
    expect(validateCronLine('*/0 * * * * x')).toBeTruthy();
    expect(validateCronLine('* * * * * a\nb')).toMatch(/single line/);
  });
  it('describes schedules', () => {
    expect(describeCron('30 2 * * *')).toBe('At 02:30');
    expect(describeCron('*/5 * * * *')).toBe('Every 5 minutes');
    expect(describeCron('@weekly')).toBe('Every Sunday at 00:00');
  });
});

describe('log time filtering', () => {
  it('parses common formats', () => {
    expect(parseLogTime('2026-11-14 10:00:01 x')).toBe(new Date(2026, 10, 14, 10, 0, 1).getTime());
    expect(parseLogTime('Nov 14 13:45:01 host sshd[1]: x', 2026)).toBe(new Date(2026, 10, 14, 13, 45, 1).getTime());
    expect(parseLogTime('10.0.0.1 - - [14/Nov/2026:13:45:01 +0000] "GET /"')).toBe(new Date(2026, 10, 14, 13, 45, 1).getTime());
    expect(parseLogTime('[Sat Nov 14 13:45:01.123 2026] [core:error] x')).toBe(new Date(2026, 10, 14, 13, 45, 1).getTime());
    expect(parseLogTime('no timestamp')).toBeNull();
  });
  it('keeps continuation lines with their entry', () => {
    const lines = ['2026-11-14 10:00:00 a', '2026-11-14 11:00:00 b', '  trace', '2026-11-14 12:00:00 c'];
    expect(filterByTime(lines, new Date(2026, 10, 14, 10, 30).getTime(), new Date(2026, 10, 14, 11, 30).getTime())).toEqual(['2026-11-14 11:00:00 b', '  trace']);
  });
});

describe('formatting helpers', () => {
  it('formats sizes, modes and errors', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatMode(0o754)).toBe('rwxr-xr--');
    expect(toAppError('boom')).toEqual({ code: 'unknown', message: 'boom' });
    expect(toAppError({ code: 'x', message: 'y' })).toEqual({ code: 'x', message: 'y' });
  });
});

describe('frontend security invariants (static)', () => {
  const files: string[] = [];
  const walk = (dir: string) => { for (const f of readdirSync(dir)) { const p = join(dir, f); if (statSync(p).isDirectory()) walk(p); else if (/\.tsx?$/.test(f) && !/\.test\./.test(f)) files.push(p); } };
  walk(join(__dirname, '..'));
  it('never uses browser storage (except the theme paint cache)', () => {
    for (const f of files) {
      const text = readFileSync(f, 'utf8');
      if (f.replace(/\\/g, '/').endsWith('src/theme.ts')) {
        // The only allowed use: caching the non-sensitive theme preference under one fixed key.
        const keys = [...text.matchAll(/localStorage\.(?:getItem|setItem)\(([^,)]+)/g)].map(m => m[1].trim());
        expect(keys.every(k => k === 'CACHE_KEY'), f).toBe(true);
        expect(text).toContain("const CACHE_KEY = 'sp-theme'");
        expect(text).not.toMatch(/sessionStorage|indexedDB/);
        continue;
      }
      expect(text, f).not.toMatch(/localStorage|sessionStorage|indexedDB/);
    }
  });
  it('contains no hardcoded fixture credentials', () => {
    for (const f of files) expect(readFileSync(f, 'utf8'), f).not.toMatch(/test-only-password|serverpilot-test-only/);
  });
  it('contains no simulated data markers', () => {
    for (const f of files) expect(readFileSync(f, 'utf8'), f).not.toMatch(/Simulated execution|mock data|fake/i);
  });
});
