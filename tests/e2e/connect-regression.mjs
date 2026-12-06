// Regression test for the Connect crash (0xC0000409 / BEX64, Phase 2 build 6af92839).
// Drives the REAL desktop UI against the loopback dev SSH server (src-tauri/examples/devsshd.rs) — no Docker,
// no real servers. Run devsshd first:
//   set DEVSSHD_PASSWORD=devsshd-test-only-password
//   src-tauri\target\release\examples\devsshd.exe 22299 %TEMP%\sp-devsshd\state
// Then: node tests/e2e/connect-regression.mjs [path-to-exe]
// Passes when Connect -> trust -> Dashboard (background metrics sampler) -> charts -> Terminal all work and the
// process is still alive; fails (reporting the exit code) if the app terminates.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const exe = process.argv.slice(2).find(a => !a.startsWith('--')) ?? join(root, 'src-tauri', 'target', 'release', 'serverpilot-studio.exe');
const PORT = Number(process.env.DEVSSHD_PORT ?? 22299);
const PW = process.env.DEVSSHD_PASSWORD ?? 'devsshd-test-only-password';
const CDP_PORT = 9800 + Math.floor(Math.random() * 150);
const dataDir = mkdtempSync(join(tmpdir(), 'sp-connect-'));
const results = [];
const sleep = ms => new Promise(r => setTimeout(r, ms));
let exitCode = null;

const app = spawn(exe, [], { env: { ...process.env, SERVERPILOT_DATA_DIR: dataDir, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${CDP_PORT}`, RUST_BACKTRACE: '1' }, stdio: ['ignore', 'ignore', 'pipe'] });
let stderr = '';
app.stderr.on('data', d => { stderr += d.toString(); });
app.on('exit', code => { exitCode = code; });
const keepAlive = setInterval(() => {}, 1000);

function step(name, ok, detail = '') { results.push({ name, ok }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  — ${detail}` : ''}`); if (!ok) throw new Error(name); }
let ws, seq = 0; const pending = new Map();
const cdp = (method, params = {}) => new Promise((resolve, reject) => { if (ws.readyState !== 1) return reject(new Error('DevTools connection is not open')); const id = ++seq; pending.set(id, { resolve, reject }); ws.send(JSON.stringify({ id, method, params })); });
async function js(expression) {
  if (exitCode !== null) throw new Error(`app terminated (exit code ${exitCode} = 0x${(exitCode >>> 0).toString(16)})`);
  const r = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
}
async function waitFor(desc, expr, timeout = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (exitCode !== null) throw new Error(`app terminated while waiting for ${desc} (exit code 0x${(exitCode >>> 0).toString(16)})`);
    try { const v = await js(expr); if (v) return v; } catch (e) { if (exitCode !== null) throw e; }
    await sleep(250);
  }
  throw new Error(`timeout: ${desc}`);
}
const H = `window.__t={btn(t,s=document){return [...s.querySelectorAll('button')].find(b=>b.textContent.trim()===t&&!b.disabled)},click(t,s){const b=this.btn(t,s);if(!b)throw new Error('no button '+t);b.click();return true},
field(l,s=document){const x=[...s.querySelectorAll('label')].find(y=>y.textContent.trim().startsWith(l));if(!x)throw new Error('no field '+l);return x.querySelector('input,select,textarea')},
set(el,v){const p=el.tagName==='SELECT'?HTMLSelectElement.prototype:HTMLInputElement.prototype;Object.getOwnPropertyDescriptor(p,'value').set.call(el,v);el.dispatchEvent(new Event(el.tagName==='SELECT'?'change':'input',{bubbles:true}));return true},
fill(l,v,s){return this.set(this.field(l,s),v)},modal(){const m=document.querySelectorAll('.modal');return m[m.length-1]},text(){return document.body.innerText},
nav(p){const b=[...document.querySelectorAll('nav button')].find(x=>x.textContent.trim().endsWith(p));b.click();return true},row(n){return [...document.querySelectorAll('.server')].find(s=>s.querySelector('.server-name')?.textContent===n)}};true`;

try {
  let target;
  for (let i = 0; i < 60 && !target; i++) { await sleep(500); try { target = (await (await fetch(`http://127.0.0.1:${CDP_PORT}/json`)).json()).find(t => t.type === 'page'); } catch { /* starting */ } }
  if (!target) throw new Error('WebView2 debugging endpoint did not come up');
  ws = new WebSocket(target.webSocketDebuggerUrl);
  ws.onmessage = m => { const d = JSON.parse(m.data); const p = pending.get(d.id); if (p) { pending.delete(d.id); d.error ? p.reject(new Error(d.error.message)) : p.resolve(d.result); } };
  ws.onclose = () => { for (const [, p] of pending) p.reject(new Error(`DevTools connection closed (app exit code: ${exitCode === null ? 'still running' : '0x' + (exitCode >>> 0).toString(16)})`)); pending.clear(); };
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  await waitFor('app ui', `!!document.querySelector('.brand')`);
  await js(H);

  await js(`__t.click('Add your first server')`);
  await waitFor('editor', `!!__t.modal()`);
  await js(`__t.fill('Name','devsshd');__t.fill('Environment','test');__t.fill('Host','127.0.0.1');__t.fill('Port','${PORT}');__t.fill('Username','devuser');__t.fill('Password',${JSON.stringify(PW)});true`);
  await sleep(200);
  await js(`__t.click('Save profile')`);
  await waitFor('profile', `!!__t.row('devsshd') && !__t.modal()`);
  await js(`__t.click('Connect', __t.row('devsshd'))`);
  await waitFor('trust dialog', `!!document.querySelector('[data-testid=fingerprint]')`);
  await js(`__t.click('Trust and connect')`);
  await waitFor('connected', `!!__t.btn('Disconnect', __t.row('devsshd'))`, 30000);
  step('Connect + explicit host-key trust succeeds', true);

  // Dashboard is the landing page: it starts the background metrics sampler (the crashing path in 6af92839).
  await js(`__t.nav('Dashboard')`);
  await waitFor('dashboard data', `__t.text().includes('DevSSHD Test Linux')`, 30000);
  step('dashboard loads live (dev) metrics without terminating the app', exitCode === null);
  await waitFor('chart lines from >=2 samples', `document.querySelectorAll('.chart polyline').length > 0`, 45000);
  step('metrics sampler records history and charts render', true);

  await js(`__t.nav('Terminal')`);
  await waitFor('shell banner', `[...document.querySelectorAll('.xterm-rows')].some(r => r.innerText.includes('devsshd interactive shell'))`, 20000);
  step('terminal opens on the same session', true);

  // Theme switching must not disconnect sessions or remount terminals.
  const bgBefore = await js(`getComputedStyle(document.querySelector('.xterm-viewport')).backgroundColor`);
  await js(`__t.nav('Settings')`);
  await waitFor('appearance', `!!document.querySelector('[aria-label="Theme"]')`);
  const themeTarget = (await js(`document.documentElement.getAttribute('data-theme')`)) === 'dark' ? 'Light' : 'Dark';
  await js(`__t.click(${JSON.stringify(themeTarget)}, document.querySelector('[aria-label="Theme"]'))`);
  await waitFor('theme applied', `document.documentElement.getAttribute('data-theme') === ${JSON.stringify(themeTarget.toLowerCase())}`);
  const surface = await js(`getComputedStyle(document.body).backgroundColor`);
  await js(`__t.nav('Terminal')`);
  await sleep(500);
  const bgAfter = await js(`getComputedStyle(document.querySelector('.xterm-viewport')).backgroundColor`);
  const stillConnected = await js(`!!__t.btn('Disconnect', __t.row('devsshd'))`);
  const sameTerminal = await js(`[...document.querySelectorAll('.xterm-rows')].some(r => r.innerText.includes('devsshd interactive shell'))`);
  step('theme switch recolors UI and terminal without disconnecting', bgBefore !== bgAfter && stillConnected && sameTerminal, `${bgBefore} -> ${bgAfter}; body ${surface}`);
  const saved = JSON.parse(readFileSync(join(dataDir, 'settings.json'), 'utf8'));
  step('theme preference persisted in settings', saved.theme === themeTarget.toLowerCase());

  await js(`__t.click('Disconnect', __t.row('devsshd'))`);
  await waitFor('disconnected', `!!__t.btn('Connect', __t.row('devsshd'))`);
  await js(`__t.click('Connect', __t.row('devsshd'))`);
  await waitFor('reconnected', `!!__t.btn('Disconnect', __t.row('devsshd'))`, 30000);
  step('disconnect + pinned reconnect, process still alive', exitCode === null);
  const logPath = join(dataDir, 'logs', 'serverpilot.log');
  const log = existsSync(logPath) ? readFileSync(logPath, 'utf8') : '';
  step('diagnostic log records SSH lifecycle without secrets', /connect attempt/.test(log) && /connected session=/.test(log) && /monitor start/.test(log) && /disconnected session=/.test(log) && !log.includes(PW));
} catch (e) {
  console.log(`ERROR ${e.message}`);
  results.push({ name: 'run', ok: false });
} finally {
  await sleep(500);
  const alive = exitCode === null;
  try { execFileSync('powershell', ['-NoProfile', '-Command', `$p=Get-Process -Id ${app.pid} -ErrorAction SilentlyContinue; if($p){[void]$p.CloseMainWindow(); if(-not $p.WaitForExit(10000)){$p.Kill()}}`], { stdio: 'ignore' }); } catch { /* ignore */ }
  await sleep(500);
  // Clean up the test credential stored by this run only.
  try {
    if (existsSync(join(dataDir, 'profiles.json'))) for (const p of JSON.parse(readFileSync(join(dataDir, 'profiles.json'), 'utf8'))) execFileSync('cmd', ['/c', `cmdkey /delete:"${p.id}:password.ServerPilot Studio"`], { stdio: 'ignore', windowsVerbatimArguments: true });
  } catch { /* not present */ }
  if (stderr.trim()) console.log('--- app stderr (panic diagnostics) ---\n' + stderr.trim().split(/\r?\n/).slice(0, 40).join('\n'));
  const failed = results.filter(r => !r.ok).length;
  console.log(`\n${results.length - failed} passed, ${failed} failed; process alive at end: ${alive}; exit code: ${exitCode === null ? 'n/a (closed by test)' : `0x${(exitCode >>> 0).toString(16)}`}`);
  clearInterval(keepAlive);
  process.exit(failed ? 1 : 0);
}
