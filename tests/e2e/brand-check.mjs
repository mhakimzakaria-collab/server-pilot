// Read-only branding/compatibility check of a built app (no connections, no writes to profiles or credentials).
// Verifies window title, sidebar wordmark and About against the brand file, and — when run against the real data
// folder — that existing profiles are listed and their Credential Manager entries are still found.
//   node tests/e2e/brand-check.mjs <exe> <brand-json> [--real-data | --data-dir <copy of a data folder>]
import { spawn, execFileSync } from 'node:child_process';
import { readFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ddIdx = process.argv.indexOf('--data-dir');
const dataDirArg = ddIdx > 0 ? process.argv[ddIdx + 1] : undefined;
const [exe, brandFile] = process.argv.slice(2).filter((a, i, all) => !a.startsWith('--') && all[i - 1] !== '--data-dir');
const realData = process.argv.includes('--real-data') || !!dataDirArg;
const brand = JSON.parse(readFileSync(brandFile, 'utf8'));
const PORT = 9950 + Math.floor(Math.random() * 40);
const env = { ...process.env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT}` };
if (dataDirArg) env.SERVERPILOT_DATA_DIR = dataDirArg;
else if (!realData) env.SERVERPILOT_DATA_DIR = mkdtempSync(join(tmpdir(), 'sp-brand-'));
else delete env.SERVERPILOT_DATA_DIR;
const app = spawn(exe, [], { env, stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const results = [];
const step = (name, ok, detail = '') => { results.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  — ${detail}` : ''}`); };
let ws, seq = 0; const pending = new Map();
const js = expression => new Promise((resolve, reject) => { const id = ++seq; pending.set(id, { resolve, reject }); ws.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression, awaitPromise: true, returnByValue: true } })); });
const val = async e => (await js(e)).result.value;
async function waitFor(expr, t = 20000) { const s = Date.now(); while (Date.now() - s < t) { try { const v = await val(expr); if (v) return v; } catch { /* loading */ } await sleep(250); } throw new Error('timeout ' + expr); }
try {
  let target;
  for (let i = 0; i < 60 && !target; i++) { await sleep(500); try { target = (await (await fetch(`http://127.0.0.1:${PORT}/json`)).json()).find(t => t.type === 'page'); } catch { /* starting */ } }
  ws = new WebSocket(target.webSocketDebuggerUrl);
  ws.onmessage = m => { const d = JSON.parse(m.data); const p = pending.get(d.id); if (p) { pending.delete(d.id); p.resolve(d.result); } };
  await new Promise(r => { ws.onopen = r; });
  await waitFor(`!!document.querySelector('.brand')`);
  step('document title', (await val('document.title')) === brand.displayName, await val('document.title'));
  const wordmark = await val(`document.querySelector('.brand').textContent`);
  step('sidebar wordmark', wordmark === brand.wordmark.primary + brand.wordmark.accent + brand.wordmark.tagline, wordmark);
  await val(`[...document.querySelectorAll('nav button')].find(b => b.textContent.trim().endsWith('Settings')).click(), true`);
  const about = await waitFor(`document.querySelector('.about')?.innerText`);
  step('About shows display name, version, channel, commit', about.includes(brand.displayName) && about.includes(JSON.parse(readFileSync(join(process.cwd(), 'package.json'), 'utf8')).version) && /Git commit\s+\S+/.test(about), about.split('\n').slice(0, 6).join(' | '));
  step('About shows the stable identifier', about.includes(brand.identity.bundleIdentifier));
  if (realData) {
    const names = await val(`[...document.querySelectorAll('.server-name')].map(n => n.textContent)`);
    step('existing profiles still listed after rename', names.length > 0, `${names.length} profile(s)`);
    // Open the first profile's editor and read the password placeholder (credential_status) — then cancel.
    await val(`document.querySelector('.server [aria-label^="Edit"]').click(), true`);
    await waitFor(`document.querySelectorAll('.modal input[type=password]').length > 0`);
    let ph = '';
    for (let i = 0; i < 20; i++) { ph = await val(`[...document.querySelectorAll('.modal input[type=password]')].map(i => i.placeholder).join(' | ')`); if (/Stored in Windows Credential Manager/.test(ph)) break; await sleep(250); }
    await val(`[...document.querySelectorAll('.modal button')].find(b => b.textContent.trim() === 'Cancel').click(), true`);
    step('existing credential still found in Windows Credential Manager', /Stored in Windows Credential Manager/.test(ph), ph);
  }
} catch (e) { console.log('ERROR ' + e.message); results.push(false); }
finally {
  try { execFileSync('powershell', ['-NoProfile', '-Command', `$p=Get-Process -Id ${app.pid} -ErrorAction SilentlyContinue; if($p){[void]$p.CloseMainWindow(); [void]$p.WaitForExit(10000)}`], { stdio: 'ignore' }); } catch { /* ignore */ }
  const failed = results.filter(r => !r).length;
  console.log(`${results.length - failed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
