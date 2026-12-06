// End-to-end test of the RELEASE desktop app against the Docker fixtures.
// Drives the real WebView2 UI through the Chrome DevTools Protocol (remote debugging port),
// so every step goes React UI -> Tauri IPC -> Rust backend -> SSH fixture.
//
// Usage: node tests/e2e/desktop-e2e.mjs [path-to-exe]
// Requires: fixtures up (tests/ssh-fixture/compose.yaml), Node 22+ (global WebSocket/fetch).
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, existsSync, rmSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const OFFLINE = process.argv.includes('--offline'); // Docker-independent subset
const exe = process.argv.slice(2).find(a => !a.startsWith('--')) ?? join(root, 'src-tauri', 'target', 'release', 'serverpilot-studio.exe');
const compose = readFileSync(join(root, 'tests', 'ssh-fixture', 'compose.yaml'), 'utf8');
const SSH_PW = compose.match(/USER_PASSWORD: "([^"]+)"/)[1]; // test-only fixture value, never printed
const DB_PW = compose.match(/MARIADB_PASSWORD: "([^"]+)"/)[1];
const PORT = 9333 + Math.floor(Math.random() * 500);
const dataDir = mkdtempSync(join(tmpdir(), 'sp-e2e-'));
const exportDir = mkdtempSync(join(tmpdir(), 'sp-e2e-exports-'));
const results = [];
const sleep = ms => new Promise(r => setTimeout(r, ms));

function step(name, ok, detail = '') {
  results.push({ name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  — ${detail}` : ''}`);
  if (!ok) throw new Error(`Step failed: ${name} ${detail}`);
}

const app = spawn(exe, [], {
  env: { ...process.env, SERVERPILOT_DATA_DIR: dataDir, SERVERPILOT_EXPORT_DIR: exportDir, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT}` },
  stdio: 'ignore',
});
let exitCode = null;
app.on('exit', code => { exitCode = code; });

let ws, seq = 0;
const pending = new Map();
async function cdp(method, params = {}) {
  const id = ++seq;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}
async function js(expression) {
  const r = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(`JS error: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
  return r.result.value;
}
async function waitFor(desc, expression, timeout = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try { const v = await js(expression); if (v) return v; } catch { /* page reloading */ }
    await sleep(250);
  }
  throw new Error(`Timed out waiting for: ${desc}`);
}

// DOM helpers injected into the page.
const HELPERS = `
window.__t = {
  btn(text, scope = document) { return [...scope.querySelectorAll('button')].find(b => b.textContent.trim() === text && !b.disabled); },
  click(text, scope) { const b = this.btn(text, scope); if (!b) throw new Error('button not found: ' + text); b.click(); return true; },
  field(label, scope = document) {
    const l = [...scope.querySelectorAll('label')].find(x => x.textContent.trim().startsWith(label));
    if (!l) throw new Error('field not found: ' + label);
    return l.querySelector('input,select,textarea');
  },
  set(el, v) {
    const proto = el.tagName === 'SELECT' ? HTMLSelectElement.prototype : el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
    el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
    return true;
  },
  fill(label, v, scope) { return this.set(this.field(label, scope), v); },
  modal() { const m = document.querySelectorAll('.modal'); return m[m.length - 1]; },
  text() { return document.body.innerText; },
  term() { const slots = [...document.querySelectorAll('.term-slot')].filter(s => s.style.display !== 'none'); return slots.length ? slots[0].querySelector('.xterm-rows')?.innerText ?? '' : ''; },
  nav(page) { const b = [...document.querySelectorAll('nav button')].find(x => x.textContent.trim().endsWith(page)); if (!b) throw new Error('nav not found: ' + page); b.click(); return true; },
  serverRow(name) { return [...document.querySelectorAll('.server')].find(s => s.querySelector('.server-name')?.textContent === name); },
  row(paneIndex, name) { return [...document.querySelectorAll('.fpane')[paneIndex].querySelectorAll('tbody tr')].find(r => r.cells[0].textContent.replace(/^\\S+/, '').trim() === name || r.cells[0].textContent.endsWith(name)); },
  dbl(el) { el.dispatchEvent(new MouseEvent('dblclick', { bubbles: true })); return true; },
  sel(el) { el.dispatchEvent(new MouseEvent('click', { bubbles: true })); return true; },
};
true`;

async function typeInTerminal(text) {
  await js(`document.querySelector('.term-slot:not([style*="none"]) .xterm-helper-textarea').focus(), true`);
  await cdp('Input.insertText', { text });
}
async function pressEnter() {
  await cdp('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
  await cdp('Input.dispatchKeyEvent', { type: 'char', text: '\r' });
  await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
}
async function ctrlC() {
  await cdp('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'c', code: 'KeyC', windowsVirtualKeyCode: 67, modifiers: 2 });
  await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key: 'c', code: 'KeyC', windowsVirtualKeyCode: 67, modifiers: 2 });
}
async function command(cmd) { await typeInTerminal(cmd); await pressEnter(); }

function hostFingerprint(container, file) {
  const out = execFileSync('docker', ['exec', container, 'ssh-keygen', '-lf', file], { encoding: 'utf8' });
  return out.split(/\s+/)[1];
}

async function addProfile(name, port, env = 'test') {
  await js(`__t.click(document.querySelector('.server') ? '＋' : 'Add your first server')`).catch(() => js(`document.querySelector('[aria-label="New server profile"]').click(), true`));
  await waitFor('profile editor', `!!__t.modal()`);
  await js(`__t.fill('Name', ${JSON.stringify(name)}); __t.fill('Environment', ${JSON.stringify(env)}); __t.fill('Host', '127.0.0.1'); __t.fill('Port', '${port}'); __t.fill('Username', 'serverpilot'); __t.fill('Password', ${JSON.stringify(SSH_PW)}); true`);
  await js(`__t.click('Save profile')`);
  await waitFor(`profile ${name} listed`, `!!__t.serverRow(${JSON.stringify(name)}) && !__t.modal()`);
}

async function connectWithTrust(name, container, expectPrompt = true) {
  await js(`__t.click('Connect', __t.serverRow(${JSON.stringify(name)}))`);
  if (expectPrompt) {
    const fp = await waitFor('host-key dialog', `document.querySelector('[data-testid=fingerprint]')?.textContent`);
    const expected = hostFingerprint(container, container.includes('legacy') ? '/etc/ssh/ssh_host_ed25519_key.pub' : '/config/ssh_host_keys/ssh_host_ed25519_key.pub');
    step(`${name}: trust dialog shows the server's real SHA-256 fingerprint`, fp === expected, fp);
    await js(`__t.click('Trust and connect')`);
  }
  await waitFor(`${name} connected`, `!!__t.btn('Disconnect', __t.serverRow(${JSON.stringify(name)}))`, 30000);
}


async function offlineSteps() {
  // Profile management without a server.
  await addProfileNoConnect('offline-profile');
  const stored = readFileSync(join(dataDir, 'profiles.json'), 'utf8');
  step('profile saved without password (offline)', stored.includes('offline-profile') && !stored.includes(SSH_PW));

  // Empty / no-session states render without errors.
  for (const page of ['Dashboard', 'Cron', 'Logs', 'Services', 'Files']) {
    await js(`__t.nav(${JSON.stringify(page)})`);
    await waitFor(`${page} empty state`, `__t.text().includes('No active SSH session') || __t.text().includes('No server connected')`, 5000);
  }
  step('module pages show clear no-session states', true);

  // AI provider configuration UI (Ollama needs no key; nothing is sent anywhere).
  await js(`__t.nav('Settings')`);
  await waitFor('settings', `__t.text().includes('AI assistant')`);
  await js(`(() => { const s = [...document.querySelectorAll('select')].find(x => x.getAttribute('aria-label') === 'Add provider type'); return __t.set(s, 'ollama'); })()`);
  await waitFor('provider editor', `__t.modal()?.innerText.includes('Add AI provider')`);
  await js(`__t.fill('Display name', 'Local Ollama E2E'); __t.fill('Model ID', 'llama3:8b'); true`);
  await sleep(300);
  await js(`__t.click('Save', __t.modal())`);
  await waitFor('provider listed', `__t.text().includes('Local Ollama E2E')`, 10000);
  const settings = JSON.parse(readFileSync(join(dataDir, 'settings.json'), 'utf8'));
  step('AI provider configured through the UI (stored without secrets)', settings.aiProviders?.some(p => p.name === 'Local Ollama E2E' && p.kind === 'ollama' && p.model === 'llama3:8b') && !JSON.stringify(settings).match(/sk-|api_?key"\s*:\s*"[^"]/i));
  await js(`__t.click('Remove', [...document.querySelectorAll('tr')].find(r => r.textContent.includes('Local Ollama E2E')))`);
  await waitFor('remove confirm', `__t.modal()?.innerText.includes('Remove Local Ollama E2E')`);
  await js(`__t.click('Confirm', __t.modal())`);
  await waitFor('provider removed', `!__t.text().includes('Local Ollama E2E')`, 10000);
  step('AI provider removal works', true);

  // Audit filtering + CSV export (native dialog bypassed via SERVERPILOT_EXPORT_DIR).
  await js(`__t.nav('Audit')`);
  await waitFor('audit rows', `__t.text().includes('ai.provider.save')`, 10000);
  await js(`__t.click('Last 24 hours')`);
  await sleep(500);
  await js(`__t.click('Export CSV (all matching)')`);
  const auditFile = await waitForFile(/^serverpilot-audit-.*\.csv$/);
  const auditCsv = readFileSync(auditFile, 'utf8');
  step('audit CSV export is valid (BOM, header, redacted rows)', auditCsv.startsWith('﻿timestamp_utc,unix_time,action,target,outcome,details') && auditCsv.includes('ai.provider.save') && !auditCsv.includes(SSH_PW));
}

async function addProfileNoConnect(name) {
  await js(`document.querySelector('[aria-label="New server profile"]') ? (document.querySelector('[aria-label="New server profile"]').click(), true) : __t.click('Add your first server')`);
  await waitFor('profile editor', `!!__t.modal()`);
  await js(`__t.fill('Name', ${JSON.stringify(name)}); __t.fill('Environment', 'test'); __t.fill('Host', '127.0.0.1'); __t.fill('Port', '22222'); __t.fill('Username', 'serverpilot'); __t.fill('Password', ${JSON.stringify(SSH_PW)}); true`);
  await sleep(200);
  await js(`__t.click('Save profile')`);
  await waitFor(`profile ${name} listed`, `!!__t.serverRow(${JSON.stringify(name)}) && !__t.modal()`);
}

async function waitForFile(pattern, timeout = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const hit = readdirSync(exportDir).find(f => pattern.test(f));
    if (hit) { await sleep(300); return join(exportDir, hit); }
    await sleep(250);
  }
  throw new Error(`export file matching ${pattern} not written`);
}

async function phase2OnlineSteps() {
  // Cron: root owner via sudo with the stored SSH password (CentOS 7 fixture, 1,150-line root crontab).
  await js(`__t.serverRow('legacy').querySelector('.server-main').click(), true`);
  await js(`__t.nav('Cron')`);
  await waitFor('cron page', `!!document.querySelector('[aria-label="Crontab owner"]')`, 20000);
  await js(`__t.set(document.querySelector('[aria-label="Crontab owner"]'), 'root')`);
  await waitFor('root crontab', `__t.text().includes('1,1') && document.querySelector('.identity .owner')?.textContent === 'root'`, 30000);
  step('cron owner selection shows root crontab via sudo (read-only by default)', await js(`__t.text().includes('Read-only') && __t.text().includes('sudo -S crontab -u root')`));

  // Dashboard: charts render from recorded samples; snapshot CSV + PDF report exports.
  await js(`__t.nav('Dashboard')`);
  await js(`__t.set(document.querySelector('[aria-label="Refresh interval"]'), '5')`);
  await waitFor('two samples -> chart lines', `document.querySelectorAll('.chart polyline').length > 0`, 40000);
  step('dashboard charts render real samples', true);
  await js(`__t.click('Export ▾') || true`).catch(() => {});
  await js(`(() => { const b = [...document.querySelectorAll('.menu button')].find(x => x.textContent.startsWith('Export')); b.click(); return true; })()`);
  await js(`__t.click('Snapshot (CSV)')`);
  const snap = readFileSync(await waitForFile(/^server-snapshot-.*\.csv$/), 'utf8');
  step('dashboard snapshot CSV is valid', snap.includes('section,item,metric,value,unit') && snap.includes('collected_at'));
  await js(`(() => { const b = [...document.querySelectorAll('.menu button')].find(x => x.textContent.startsWith('Export')); b.click(); return true; })()`);
  await js(`__t.click('Health report (PDF)')`);
  const pdf = readFileSync(await waitForFile(/^health-report-.*\.pdf$/, 40000));
  step('dashboard PDF report is a valid PDF', pdf.subarray(0, 5).toString() === '%PDF-' && pdf.length > 2000);

  // Database: read-write profile, explicit write mode, transaction rollback leaves data unchanged.
  await js(`__t.serverRow('fixture').querySelector('.server-main').click(), true`);
  await js(`__t.nav('Database')`);
  await js(`__t.click('New connection')`);
  await waitFor('db editor', `!!__t.modal()`);
  const fixtureId = JSON.parse(readFileSync(join(dataDir, 'profiles.json'), 'utf8')).find(p => p.name === 'fixture').id;
  await js(`__t.fill('Name', 'rw-db'); __t.fill('Reach through', ${JSON.stringify(fixtureId)}); __t.fill('Database host', 'mariadb'); __t.fill('Port', '3306'); __t.fill('User', 'spuser'); __t.fill('Password', ${JSON.stringify(DB_PW)}); __t.fill('Default database', 'spfixture'); __t.fill('Access mode', 'rw'); true`);
  await sleep(300);
  await js(`__t.click('Save')`);
  await js(`__t.click('Connect', [...document.querySelectorAll('tr')].find(r => r.textContent.includes('rw-db')))`);
  await waitFor('read-only session badge', `__t.text().includes('Read-only session')`, 30000);
  await js(`__t.click('Enable write mode…')`);
  await js(`__t.click('Enable write mode', __t.modal())`);
  await waitFor('write mode on', `__t.text().includes('Write mode ON')`);
  await js(`__t.click('Begin transaction')`);
  await waitFor('tx open', `__t.text().includes('Transaction open')`);
  await js(`__t.click('SQL'); __t.set(document.querySelector('textarea.sql'), "INSERT INTO customers (name) VALUES ('e2e-rollback')"); true`);
  await sleep(300);
  await js(`__t.click('Execute (Ctrl+Enter)')`);
  await js(`__t.click('Execute', __t.modal())`);
  await waitFor('1 statement pending', `__t.text().includes('1 uncommitted statement')`);
  await js(`__t.click('Roll back')`);
  await waitFor('rolled back', `!__t.text().includes('Transaction open')`);
  const count = execFileSync('docker', ['exec', 'serverpilot-mariadb-fixture', 'mariadb', '-uspuser', `-p${DB_PW}`, '-N', '-e', "SELECT COUNT(*) FROM spfixture.customers WHERE name='e2e-rollback'"], { encoding: 'utf8' }).trim();
  step('database write mode + transaction rollback leaves data unchanged', count === '0');
}

try {
  // Attach to the WebView.
  let target;
  for (let i = 0; i < 60 && !target; i++) {
    await sleep(500);
    try { target = (await (await fetch(`http://127.0.0.1:${PORT}/json`)).json()).find(t => t.type === 'page'); } catch { /* not up yet */ }
  }
  if (!target) throw new Error('WebView2 debugging endpoint did not come up');
  ws = new WebSocket(target.webSocketDebuggerUrl);
  ws.onmessage = m => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { const p = pending.get(d.id); pending.delete(d.id); d.error ? p.reject(new Error(d.error.message)) : p.resolve(d.result); } };
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  await waitFor('app rendered', `document.querySelector('.brand')?.textContent.includes('PILOT')`);
  step('release app renders its UI from bundled assets (no Vite)', true, target.url);
  await js(HELPERS);
  if (OFFLINE) { await offlineSteps(); } else {

  // 1. Profile + first-use trust.
  await addProfile('fixture', 22222);
  const stored = readFileSync(join(dataDir, 'profiles.json'), 'utf8');
  step('profile saved to disk without the password', !stored.includes(SSH_PW) && stored.includes('"username": "serverpilot"'));

  await js(`__t.click('Connect', __t.serverRow('fixture'))`);
  await waitFor('host-key dialog', `!!document.querySelector('[data-testid=fingerprint]')`);
  await js(`__t.click('Cancel', __t.modal())`);
  await sleep(800);
  step('cancelling trust does not pin or connect', !existsSync(join(dataDir, 'known_hosts.json')) || readFileSync(join(dataDir, 'known_hosts.json'), 'utf8').trim() === '{}');

  await connectWithTrust('fixture', 'serverpilot-ssh-fixture');
  step('known_hosts.json pinned after explicit trust', readFileSync(join(dataDir, 'known_hosts.json'), 'utf8').includes('127.0.0.1:22222'));

  // 2. Terminal.
  await js(`__t.nav('Terminal')`);
  await waitFor('xterm opened', `document.querySelector('.term-slot:not([style*="none"]) .xterm-helper-textarea') && __t.term().includes('$')`, 20000).catch(() => {});
  await command('whoami && pwd && echo E2E-$((6*7))');
  const termOut = await waitFor('command output', `__t.term().includes('E2E-42') && __t.term()`);
  step('terminal runs Linux commands', termOut.includes('serverpilot') && termOut.includes('E2E-42'));
  await command('sleep 30');
  await sleep(700);
  const t0 = Date.now();
  await ctrlC();
  await command('echo AFTER-CTRL-C');
  await waitFor('prompt after Ctrl+C', `__t.term().split('AFTER-CTRL-C').length > 2`, 10000);
  step('Ctrl+C interrupts a running command', Date.now() - t0 < 10000, `${Date.now() - t0} ms`);
  const sizes = async n => (await waitFor(`size marker #${n}`, `(() => { const m = [...__t.term().matchAll(/SIZE=([0-9]+)x([0-9]+)/g)]; return m.length >= ${n} ? m[${n} - 1][0] : ''; })()`));
  await command('clear; echo SIZE=$(stty size | tr " " x)');
  const size1 = await sizes(1);
  await js(`document.querySelector('.terminal-page').style.width = '700px'; true`);
  await sleep(800);
  await command('echo SIZE=$(stty size | tr " " x)');
  const size2 = await sizes(2);
  await js(`document.querySelector('.terminal-page').style.width = ''; true`);
  step('terminal resize propagates to the remote PTY', size1 !== size2, `${size1} -> ${size2}`);

  await js(`__t.click('+ New terminal')`);
  await sleep(1500);
  await command('echo SECOND-TERMINAL');
  await waitFor('second terminal output', `__t.term().includes('SECOND-TERMINAL')`);
  step('second independent terminal on the same session', (await js(`document.querySelectorAll('.tab').length`)) === 2);

  // 3. Dashboard (real data).
  await js(`__t.nav('Dashboard')`);
  const dash = await waitFor('dashboard data', `__t.text().includes('Filesystems') && __t.text()`, 30000);
  step('dashboard shows live server data', dash.includes('Alpine') && /CPU\s+[\d.]+%/.test(dash));

  // 4. Files: upload + download with SHA-256.
  const work = mkdtempSync(join(root, 'work', 'e2e-files-'));
  const payload = Buffer.alloc(3 * 1024 * 1024 + 7); for (let i = 0; i < payload.length; i++) payload[i] = (i * 31 + 7) & 255;
  const fname = `e2e-${Date.now()}.bin`;
  writeFileSync(join(work, fname), payload);
  const sha = createHash('sha256').update(payload).digest('hex');
  await js(`__t.nav('Files')`);
  await waitFor('remote listing', `document.querySelectorAll('.fpane')[1]?.querySelectorAll('tbody tr').length >= 0 && !document.querySelectorAll('.fpane')[1].querySelector('.pane-loading')`);
  // Navigate the local pane to the temp folder through the breadcrumb input path: open each segment by double-click.
  const segments = work.split('\\');
  await waitFor('local pane loaded', `document.querySelectorAll('.fpane')[0].querySelectorAll('tbody tr').length > 0 && !document.querySelectorAll('.fpane')[0].querySelector('.pane-loading')`, 20000);
  for (let attempt = 0; attempt < 3; attempt++) {
    await js(`__t.click('This PC')`);
    try { await waitFor('drive list', `!!__t.row(0, ${JSON.stringify(segments[0] + '\\')})`, 5000); break; } catch { if (attempt === 2) throw new Error('drive list did not appear'); }
  }
  for (let i = 0; i < segments.length; i++) {
    const seg = i === 0 ? segments[0] + '\\' : segments[i];
    await waitFor(`local entry ${seg}`, `!!__t.row(0, ${JSON.stringify(seg)})`, 10000);
    await js(`__t.dbl(__t.row(0, ${JSON.stringify(seg)}))`); await sleep(300);
  }
  await waitFor('local test file', `!!__t.row(0, ${JSON.stringify(fname)})`);
  await js(`__t.sel(__t.row(0, ${JSON.stringify(fname)}))`);
  await js(`__t.click('Upload →')`);
  await waitFor('upload completed', `[...document.querySelectorAll('.qrow.completed')].some(r => r.textContent.includes(${JSON.stringify(fname)}) && r.textContent.includes('SHA-256'))`, 60000);
  await waitFor('remote file listed', `!!__t.row(1, ${JSON.stringify(fname)})`);
  const remoteSha = execFileSync('docker', ['exec', 'serverpilot-ssh-fixture', 'sh', '-c', `sha256sum /config/${fname} 2>/dev/null || sha256sum $(find / -name ${fname} 2>/dev/null | head -1)`], { encoding: 'utf8' }).split(/\s+/)[0];
  step('upload through the UI is byte-identical (SHA-256)', remoteSha === sha, sha.slice(0, 16));
  // Folder upload (recursive).
  const treeName = `e2e-tree-${Date.now()}`;
  execFileSync('cmd', ['/c', 'mkdir', join(work, treeName, 'sub', 'deep')]);
  writeFileSync(join(work, treeName, 'top.txt'), 'top');
  writeFileSync(join(work, treeName, 'sub', 'deep', 'leaf.txt'), 'leaf-content');
  await js(`__t.click('⟳ Refresh', document.querySelectorAll('.fpane')[0])`); await sleep(600);
  await js(`__t.sel(__t.row(0, ${JSON.stringify(treeName)}))`);
  await js(`__t.click('Upload →')`);
  await waitFor('folder upload completed', `[...document.querySelectorAll('.qrow.completed')].some(r => r.textContent.includes('leaf.txt'))`, 60000);
  const leaf = execFileSync('docker', ['exec', 'serverpilot-ssh-fixture', 'cat', `/config/${treeName}/sub/deep/leaf.txt`], { encoding: 'utf8' });
  step('folder upload recreates the tree remotely', leaf === 'leaf-content');
  execFileSync('docker', ['exec', 'serverpilot-ssh-fixture', 'rm', '-rf', `/config/${treeName}`]);
  // Download into a subfolder.
  const dl = join(work, 'dl'); execFileSync('cmd', ['/c', 'mkdir', dl]);
  await js(`__t.click('⟳ Refresh', document.querySelectorAll('.fpane')[0])`); await sleep(600);
  await js(`__t.dbl(__t.row(0, 'dl'))`); await sleep(600);
  await js(`__t.sel(__t.row(1, ${JSON.stringify(fname)}))`);
  await js(`__t.click('← Download')`);
  await waitFor('download completed', `[...document.querySelectorAll('.qrow.completed')].filter(r => r.textContent.includes(${JSON.stringify(fname)})).length >= 2`, 60000);
  const dlSha = createHash('sha256').update(readFileSync(join(dl, fname))).digest('hex');
  step('download through the UI is byte-identical (SHA-256)', dlSha === sha);
  // Overwrite confirmation.
  await js(`__t.sel(__t.row(1, ${JSON.stringify(fname)}))`);
  await js(`__t.click('← Download')`);
  const ow = await waitFor('overwrite dialog', `__t.modal()?.innerText`);
  step('existing destination triggers overwrite confirmation', ow.includes('Overwrite existing'));
  await js(`__t.click('Cancel', __t.modal())`);
  // Delete with confirmation.
  await js(`__t.sel(__t.row(1, ${JSON.stringify(fname)}))`);
  await js(`__t.click('Delete…')`);
  await waitFor('delete dialog', `__t.modal()?.innerText.includes('cannot be undone')`);
  await js(`__t.click('Delete permanently', __t.modal())`);
  await waitFor('remote file removed', `!__t.row(1, ${JSON.stringify(fname)})`, 15000);
  step('delete requires confirmation and removes the remote file', true);
  rmSync(work, { recursive: true, force: true });

  // 5. Disconnect / reconnect (pinned, no prompt).
  await js(`__t.click('Disconnect', __t.serverRow('fixture'))`);
  await waitFor('disconnected', `!!__t.btn('Connect', __t.serverRow('fixture'))`);
  await connectWithTrust('fixture', 'serverpilot-ssh-fixture', false);
  step('reconnect uses the pinned key without prompting', !(await js(`!!document.querySelector('[data-testid=fingerprint]')`)));

  // 6. Legacy CentOS 7: services, cron, logs.
  await addProfile('legacy', 22223);
  await connectWithTrust('legacy', 'serverpilot-legacy-fixture');
  await js(`__t.click(__t.serverRow('legacy').querySelector('.server-main') ? 'legacy' : 'legacy')`).catch(() => js(`__t.serverRow('legacy').querySelector('.server-main').click(), true`));
  await js(`__t.nav('Services')`);
  const svc = await waitFor('sysv services', `__t.text().includes('SysV init') && __t.text().includes('spdemo') && __t.text()`, 30000);
  step('services page detects SysV and lists spdemo on CentOS 7', svc.includes('spdemo'));
  await js(`__t.nav('Cron')`);
  await waitFor('cron loaded', `!!__t.btn('New entry')`, 20000);
  await js(`__t.click('New entry')`);
  await waitFor('cron editor', `!!__t.modal()`);
  await js(`__t.fill('Schedule', '*/10 * * * *'); __t.fill('Command', '/usr/bin/true # e2e'); true`);
  await sleep(300);
  await js(`__t.click('Review & apply')`);
  await waitFor('cron confirm', `__t.modal()?.innerText.includes('Apply crontab change')`);
  await js(`__t.click('Apply', __t.modal())`);
  await waitFor('cron entry visible', `__t.text().includes('/usr/bin/true # e2e')`, 20000);
  const crontab = execFileSync('docker', ['exec', 'serverpilot-legacy-fixture', 'crontab', '-u', 'serverpilot', '-l'], { encoding: 'utf8' });
  step('cron entry created through the UI exists on the server', crontab.includes('*/10 * * * * /usr/bin/true # e2e'));
  await js(`__t.nav('Logs')`);
  await waitFor('log list', `!!__t.btn('spdemo/app.log') || [...document.querySelectorAll('.log-source')].some(b => b.textContent.includes('spdemo/app.log'))`, 30000);
  await js(`[...document.querySelectorAll('.log-source')].find(b => b.textContent.includes('spdemo/app.log')).click(), true`);
  await waitFor('log content', `document.querySelector('pre.log')?.innerText.includes('legacy fixture log line')`, 20000);
  step('log viewer shows remote log content', true);

  // 7. Database through the SSH tunnel.
  await js(`__t.serverRow('fixture').querySelector('.server-main').click(), true`);
  await js(`__t.nav('Database')`);
  await js(`__t.click('New connection')`);
  await waitFor('db editor', `!!__t.modal()`);
  const fixtureId = JSON.parse(readFileSync(join(dataDir, 'profiles.json'), 'utf8')).find(p => p.name === 'fixture').id;
  await js(`__t.fill('Name', 'fixture-db'); __t.fill('Reach through', ${JSON.stringify(fixtureId)}); __t.fill('Database host', 'mariadb'); __t.fill('Port', '3306'); __t.fill('User', 'spuser'); __t.fill('Password', ${JSON.stringify(DB_PW)}); __t.fill('Default database', 'spfixture'); true`);
  await sleep(300);
  await js(`__t.click('Save')`);
  await waitFor('db profile listed', `__t.text().includes('SSH via fixture')`);
  await js(`__t.click('Connect', document.querySelector('table'))`);
  await waitFor('tables listed', `[...document.querySelectorAll('.tables button')].some(b => b.textContent.includes('customers'))`, 30000);
  await js(`[...document.querySelectorAll('.tables button')].find(b => b.textContent.includes('customers')).click(), true`);
  await waitFor('rows shown', `document.querySelector('table.grid')?.innerText.includes('Ada')`, 20000);
  step('database browse through the SSH tunnel shows real rows', true);
  await js(`__t.set(document.querySelector('textarea.sql'), 'DELETE FROM customers'); true`);
  await sleep(300);
  await js(`__t.click('Execute (Ctrl+Enter)')`);
  await waitFor('read-only refusal', `__t.text().includes('read-only')`, 10000);
  step('destructive SQL refused on a read-only profile', true);

  // 7b. Host-key mismatch through the UI: tamper with the pin and reconnect.
  await js(`__t.click('Disconnect', __t.serverRow('fixture'))`);
  await waitFor('fixture disconnected', `!!__t.btn('Connect', __t.serverRow('fixture'))`);
  const khPath = join(dataDir, 'known_hosts.json');
  const original = readFileSync(khPath, 'utf8');
  const kh = JSON.parse(original); kh['127.0.0.1:22222'].fingerprint_sha256 = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  writeFileSync(khPath, JSON.stringify(kh, null, 2));
  await js(`__t.click('Connect', __t.serverRow('fixture'))`);
  const mm = await waitFor('mismatch dialog', `__t.modal()?.innerText.includes('connection blocked') && __t.modal().innerText`, 20000);
  const trustOffered = await js(`[...__t.modal().querySelectorAll('button')].some(b => /trust/i.test(b.textContent))`);
  step('host-key mismatch blocks the connection with no trust option', mm.includes('SHA256:AAAA') && !trustOffered && !(await js(`!!__t.btn('Disconnect', __t.serverRow('fixture'))`)));
  await js(`__t.click('Close', __t.modal())`);
  writeFileSync(khPath, original);

  // 8. Audit + secrets.
  await js(`__t.nav('Audit')`);
  const audit = await waitFor('audit rows', `__t.text().includes('hostkey.trust') && __t.text()`);
  step('audit log records trust, connect, transfers and cron edits', ['ssh.connect', 'sftp.upload', 'sftp.delete', 'cron.edit'].every(a => audit.includes(a)));
  const allData = ['profiles.json', 'db_profiles.json', 'audit.jsonl', 'known_hosts.json'].filter(f => existsSync(join(dataDir, f))).map(f => readFileSync(join(dataDir, f), 'utf8')).join('\n');
  step('no password appears in any local data file', !allData.includes(SSH_PW) && !allData.includes(DB_PW));
  await phase2OnlineSteps();
  }
} catch (e) {
  console.log(`ERROR ${e.message}`);
  try { console.log('UI STATE:', await js(`JSON.stringify({ toasts: document.querySelector('.toasts')?.innerText, queue: document.querySelector('.queue')?.innerText?.slice(0, 1500), modal: __t.modal()?.innerText?.slice(0, 500), errors: [...document.querySelectorAll('.error-box')].map(e => e.innerText) })`)); } catch { /* ignore */ }
  results.push({ name: 'run', ok: false, detail: e.message });
} finally {
  // Clean shutdown: ask the window to close.
  try { await cdp('Runtime.evaluate', { expression: 'window.close()' }); } catch { /* ignore */ }
  try { ws?.close(); } catch { /* ignore */ }
  execFileSync('powershell', ['-NoProfile', '-Command', `$p=Get-Process -Id ${app.pid} -ErrorAction SilentlyContinue; if($p){[void]$p.CloseMainWindow(); if(-not $p.WaitForExit(10000)){ 'forced'; $p.Kill() } else { 'closed' }}`], { stdio: 'inherit' });
  await sleep(500);
  const failed = results.filter(r => !r.ok);
  console.log(`\n${results.length - failed.length} passed, ${failed.length} failed; app exit code: ${exitCode}`);
  // Remove test credentials stored by THIS run (only ids from this run's isolated data folder).
  try {
    const ids = [];
    for (const f of ['profiles.json', 'db_profiles.json']) if (existsSync(join(dataDir, f))) for (const p of JSON.parse(readFileSync(join(dataDir, f), 'utf8'))) ids.push(p.id);
    for (const id of ids) for (const k of ['password', 'key-passphrase', 'db-password', 'sudo-password']) {
      try { execFileSync('cmd', ['/c', `cmdkey /delete:"${id}:${k}.ServerPilot Studio"`], { stdio: 'ignore', windowsVerbatimArguments: true }); } catch { /* not present */ }
    }
    const list = execFileSync('cmd', ['/c', 'cmdkey /list'], { encoding: 'utf8' });
    const left = ids.filter(id => list.includes(`${id}:`)).length;
    console.log(`test credentials left in Credential Manager: ${left}`);
  } catch { /* best effort */ }
  process.exit(failed.length ? 1 : 0);
}
