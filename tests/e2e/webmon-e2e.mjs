// Web Traffic & Health Monitor end-to-end test (Phase 4). Drives the REAL release build's UI over the WebView2
// DevTools protocol against two loopback dev SSH servers running in exec mode (commands executed by Git Bash
// against synthetic Apache logs), plus a local HTTP fixture serving `/server-status?auto`. No Docker, no real
// servers, isolated data dir (SERVERPILOT_DATA_DIR) and export dir.
//   node tests/e2e/webmon-e2e.mjs [path-to-exe]
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, existsSync, readFileSync, readdirSync, appendFileSync, writeFileSync, renameSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const exe = process.argv.slice(2).find(a => !a.startsWith('--')) ?? join(root, 'src-tauri', 'target', 'release', 'serverpilot-studio.exe');
const devsshd = join(root, 'src-tauri', 'target', 'release', 'examples', 'devsshd.exe');
const BASH = 'C:\\Program Files\\Git\\bin\\bash.exe';
const PW = 'devsshd-test-only-password';
const PORT_A = 22301, PORT_B = 22302;
const HTTP_PORT = 18000 + Math.floor(Math.random() * 900);
const CDP_PORT = 9800 + Math.floor(Math.random() * 150);
const work = mkdtempSync(join(tmpdir(), 'sp-webmon-e2e-'));
const dataDir = join(work, 'data'), exportDir = join(work, 'exports');
for (const d of [dataDir, exportDir, join(work, 'logs-a'), join(work, 'logs-b')]) mkdirSync(d, { recursive: true });
const msys = p => p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);
const logA = join(work, 'logs-a', 'access_log'), errA = join(work, 'logs-a', 'error_log'), logB = join(work, 'logs-b', 'access_log');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const results = [];
let exitCode = null;

// ---- fixtures -------------------------------------------------------------------------------------
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAY = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const pad = n => String(n).padStart(2, '0');
const clf = d => `${pad(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +0000`;
const errTime = d => `${DAY[d.getDay()]} ${MON[d.getMonth()]} ${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.000000 ${d.getFullYear()}`;
const line = (ip, path, status, ua = 'Mozilla/5.0 (Windows NT 10.0) Chrome/120.0', method = 'GET') =>
  `${ip} - - [${clf(new Date())}] "${method} ${path} HTTP/1.1" ${status} ${200 + Math.floor(Math.random() * 3000)} "-" "${ua}" ${1000 + Math.floor(Math.random() * 400000)}\n`;
let tick = 0;
function writeTraffic() {
  tick++;
  let a = '';
  for (let i = 0; i < 6; i++) a += line(`198.51.100.${(tick + i) % 20}`, ['/', '/index.php', '/products?id=7&token=SECRET123', '/api/cart'][i % 4], i === 5 && tick % 3 === 0 ? 503 : 200);
  for (let i = 0; i < 4; i++) a += line('203.0.113.50', `/probe-${tick}-${i}${i === 0 ? '/.env' : ''}`, 404, 'sqlmap/1.7');
  if (tick % 2) a += line('2001:db8::77', '/login.php', 401, 'python-requests/2.31', 'POST');
  appendFileSync(logA, a);
  if (tick % 4 === 0) appendFileSync(errA, `[${errTime(new Date())}] [:error] [pid 4242] [client 198.51.100.3:50000] PHP Warning:  mysqli_connect(): (HY000/1040): Too many connections\n`);
  appendFileSync(logB, line(`192.0.2.${tick % 7}`, '/b-site', 200) + line('192.0.2.200', '/b-admin', 403));
}
writeFileSync(logA, ''); writeFileSync(errA, ''); writeFileSync(logB, '');
for (let i = 0; i < 5; i++) writeTraffic();
const traffic = setInterval(writeTraffic, 700);
const http = createServer((req, res) => {
  if (req.url.startsWith('/server-status')) { res.end(`127.0.0.1\nServerVersion: Apache/2.4.6 (CentOS)\nServerMPM: prefork\nTotal Accesses: ${1000 + tick * 11}\nTotal kBytes: 5000\nUptime: 3600\nReqPerSec: 1.5\nBytesPerSec: 2048\nBusyWorkers: ${20 + (tick % 10)}\nIdleWorkers: 30\nScoreboard: WWWW____KK..\n`); return; }
  res.end('ok');
}).listen(HTTP_PORT, '127.0.0.1');

const procs = {};
function startDevsshd(name, port) {
  const p = spawn(devsshd, [String(port), join(work, `state-${name}`)], { env: { ...process.env, DEVSSHD_PASSWORD: PW, DEVSSHD_EXEC_BASH: BASH }, stdio: 'ignore' });
  procs[name] = p;
  return p;
}
startDevsshd('a', PORT_A); startDevsshd('b', PORT_B);
await sleep(1500);

const app = spawn(exe, [], { env: { ...process.env, SERVERPILOT_DATA_DIR: dataDir, SERVERPILOT_EXPORT_DIR: exportDir, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${CDP_PORT}`, RUST_BACKTRACE: '1' }, stdio: ['ignore', 'ignore', 'pipe'] });
let stderr = '';
app.stderr.on('data', d => { stderr += d.toString(); });
app.on('exit', code => { exitCode = code; });
const keepAlive = setInterval(() => {}, 1000);

function step(name, ok, detail = '') { results.push({ name, ok }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  — ${detail}` : ''}`); if (!ok) throw new Error(name); }
let ws, seq = 0; const pending = new Map();
const cdp = (method, params = {}) => new Promise((resolve, reject) => { if (ws.readyState !== 1) return reject(new Error('DevTools connection is not open')); const id = ++seq; pending.set(id, { resolve, reject }); ws.send(JSON.stringify({ id, method, params })); });
async function js(expression) {
  if (exitCode !== null) throw new Error(`app terminated (exit code 0x${(exitCode >>> 0).toString(16)})`);
  const r = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
}
async function waitFor(desc, expr, timeout = 30000) {
  const start = Date.now();
  let last;
  while (Date.now() - start < timeout) {
    if (exitCode !== null) throw new Error(`app terminated while waiting for ${desc} (exit code 0x${(exitCode >>> 0).toString(16)})`);
    try { const v = await js(expr); if (v) return v; } catch (e) { last = e.message; if (exitCode !== null) throw e; }
    await sleep(300);
  }
  throw new Error(`timeout: ${desc}${last ? ` (${last})` : ''}`);
}
const H = `window.__t={btn(t,s=document){return [...s.querySelectorAll('button')].find(b=>b.textContent.trim()===t&&!b.disabled)},click(t,s){const b=this.btn(t,s);if(!b)throw new Error('no button '+t);b.click();return true},
startsBtn(t,s=document){return [...s.querySelectorAll('button')].find(b=>b.textContent.trim().startsWith(t)&&!b.disabled)},
field(l,s=document){const x=[...s.querySelectorAll('label')].find(y=>y.textContent.trim().startsWith(l));if(!x)throw new Error('no field '+l);return x.querySelector('input,select,textarea')},
set(el,v){if(!el)throw new Error('no element');if(el.type==='checkbox'){if(el.checked!==v)el.click();return true}const p=el.tagName==='SELECT'?HTMLSelectElement.prototype:HTMLInputElement.prototype;Object.getOwnPropertyDescriptor(p,'value').set.call(el,v);el.dispatchEvent(new Event(el.tagName==='SELECT'?'change':'input',{bubbles:true}));return true},
q(sel){return document.querySelector(sel)},fill(l,v,s){return this.set(this.field(l,s),v)},modal(){const m=document.querySelectorAll('.modal');return m[m.length-1]},text(){return document.body.innerText},
tab(n){const b=[...document.querySelectorAll('[role=tab]')].find(x=>x.textContent.trim().startsWith(n));b.click();return true},
nav(p){const b=[...document.querySelectorAll('nav button')].find(x=>x.textContent.trim().endsWith(p));b.click();return true},row(n){return [...document.querySelectorAll('.server')].find(s=>s.querySelector('.server-name')?.textContent===n)},
openMenu(){this.click('Export ▾');return true},pick(item){const b=[...document.querySelectorAll('[role=menuitem]')].find(x=>x.textContent.trim()===item);if(!b)throw new Error('no menu '+item);b.click();return true}};true`;

async function menu(item) {
  await js(`__t.openMenu()`);
  await waitFor('menu item ' + item, `[...document.querySelectorAll('[role=menuitem]')].some(x=>x.textContent.trim()===${JSON.stringify(item)} && !x.disabled)`, 10000);
  await js(`__t.pick(${JSON.stringify(item)})`);
}

async function addAndConnect(name, port) {
  const first = await js(`!!__t.btn('Add your first server')`);
  await js(first ? `__t.click('Add your first server')` : `document.querySelector('[aria-label="New server profile"]').click()`);
  await waitFor('editor', `!!__t.modal()`);
  await js(`__t.fill('Name','${name}');__t.fill('Environment','test');__t.fill('Host','127.0.0.1');__t.fill('Port','${port}');__t.fill('Username','devuser');__t.fill('Password',${JSON.stringify(PW)});true`);
  await sleep(200);
  await js(`__t.click('Save profile')`);
  await waitFor('profile', `!!__t.row('${name}') && !__t.modal()`);
  await js(`__t.click('Connect', __t.row('${name}'))`);
  await waitFor('trust dialog', `!!document.querySelector('[data-testid=fingerprint]')`);
  await js(`__t.click('Trust and connect')`);
  await waitFor('connected', `!!__t.btn('Disconnect', __t.row('${name}'))`, 30000);
}

async function configureMonitor(accessLog, errorLog) {
  await waitFor('wizard', `__t.text().includes('Start from a template')`);
  await js(`__t.click('Use template')`);
  await waitFor('configure step', `!!document.querySelector('[aria-label="Path of access_log"]')`);
  const fmt = '%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %D';
  await js(`(()=>{const m=__t.modal();
    __t.set(m.querySelector('[aria-label="Path of access_log"]'), ${JSON.stringify(msys(accessLog))});
    __t.set(m.querySelector('[aria-label="Format of access_log"]'), ${JSON.stringify(fmt)});
    __t.set(m.querySelector('[aria-label="Role of ssl_access_log"]'), 'disabled');
    __t.set(m.querySelector('[aria-label="Role of ssl_error_log"]'), 'disabled');
    __t.set(m.querySelector('[aria-label="Path of error_log"]'), ${JSON.stringify(errorLog ? msys(errorLog) : '/nonexistent/error_log')});
    __t.set(m.querySelector('[aria-label="Role of error_log"]'), ${JSON.stringify(errorLog ? 'error' : 'disabled')});
    __t.fill('Service name','',m);
    __t.fill('Host header / SNI','localhost',m);
    __t.fill('Port','${HTTP_PORT}',m);
    __t.fill('Status URL','http://127.0.0.1:${HTTP_PORT}/server-status?auto',m);
    __t.fill('MaxRequestWorkers','256',m);
    __t.fill('TCP ports to count','${HTTP_PORT}',m);
    __t.fill('Log poll interval','2',m);
    __t.fill('Health interval','5',m);
    return true})()`);
  await sleep(300);
  await js(`__t.click('Next: validate')`);
  await js(`__t.click('Test configuration')`);
  await waitFor('config test', `!!document.querySelector('[data-testid=config-test]')`, 60000);
  const test = await js(`document.querySelector('[data-testid=config-test]').innerText`);
  await js(`__t.click('Save and start monitoring')`);
  await waitFor('wizard closed', `!__t.modal()`);
  return test;
}

try {
  if (!existsSync(devsshd)) throw new Error(`build devsshd first: ${devsshd}`);
  if (!existsSync(BASH)) throw new Error('Git Bash is required for devsshd exec mode');
  let target;
  for (let i = 0; i < 60 && !target; i++) { await sleep(500); try { target = (await (await fetch(`http://127.0.0.1:${CDP_PORT}/json`)).json()).find(t => t.type === 'page'); } catch { /* starting */ } }
  if (!target) throw new Error('WebView2 debugging endpoint did not come up');
  ws = new WebSocket(target.webSocketDebuggerUrl);
  ws.onmessage = m => { const d = JSON.parse(m.data); const p = pending.get(d.id); if (p) { pending.delete(d.id); d.error ? p.reject(new Error(d.error.message)) : p.resolve(d.result); } };
  ws.onclose = () => { for (const [, p] of pending) p.reject(new Error(`DevTools connection closed (exit ${exitCode})`)); pending.clear(); };
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  await waitFor('app ui', `!!document.querySelector('.brand')`);
  await js(H);

  await addAndConnect('web-a', PORT_A);
  await js(`__t.nav('Web Traffic')`);
  await waitFor('empty state', `__t.text().includes('No web monitor configured')`);
  await js(`__t.startsBtn('Configure web monitor for').click()`);
  const testText = await configureMonitor(logA, errA);
  step('1. configure monitoring (wizard: template, manual overrides, Test configuration)', /readable/.test(testText) && /parsed/.test(testText), testText.split('\n').slice(0, 3).join(' | '));
  const cfgs = JSON.parse(readFileSync(join(dataDir, 'webmon.json'), 'utf8'));
  step('2. configuration saved locally, linked to the profile id, no secrets', cfgs.length === 1 && cfgs[0].sources[0].path === msys(logA) && !JSON.stringify(cfgs).includes(PW));
  await waitFor('running', `document.querySelector('[data-testid=wm-state]')?.innerText.includes('Running')`, 30000);
  step('3. start monitoring', true);
  await waitFor('records', `/[1-9][0-9,]* records ingested/.test(document.querySelector('[data-testid=wm-state]').innerText)`, 30000);
  await waitFor('rps', `parseFloat(document.querySelector('[data-testid=wm-rps] strong')?.innerText) > 0`, 30000);
  step('4. receive log events over SSH (rps > 0)', true, await js(`document.querySelector('[data-testid=wm-rps]').innerText.replace(/\\n/g,' ')`));
  await waitFor('chart', `document.querySelectorAll('.chart polyline, .chart circle').length > 0`, 60000);
  await waitFor('workers', `__t.text().includes('busy') && /of 256/.test(__t.text())`, 30000);
  step('5. live charts + mod_status worker metrics (via SSH loopback curl)', true);

  await js(`__t.tab('IP Explorer')`);
  await waitFor('ip table', `document.querySelector('[data-testid=ip-table]')?.innerText.includes('203.0.113.50')`, 20000);
  const ipText = await js(`document.querySelector('[data-testid=ip-table]').innerText`);
  await js(`[...document.querySelectorAll('[data-testid=ip-table] tr')].find(r=>r.innerText.includes('203.0.113.50')).click()`);
  await waitFor('ip detail', `document.querySelector('[data-testid=ip-detail]')?.innerText.includes('First / last seen')`, 20000);
  step('6. investigate an IP (evidence labels, detail, timeline)', /Repeated 404s|Potential scanning pattern/.test(ipText) && !/malicious/i.test(ipText));
  await js(`__t.set(document.querySelector('[aria-label="Filter CIDR"]'), '2001:db8::/32'); __t.click('Apply')`);
  await waitFor('cidr filter', `(()=>{const t=document.querySelector('[data-testid=ip-table]').innerText;return t.includes('2001:db8::77') && !t.includes('203.0.113.50')})()`, 20000);
  step('6b. IPv6 CIDR filter', true);

  await js(`__t.tab('Requests')`);
  await waitFor('requests', `!!document.querySelector('[data-testid=req-table]')`);
  await js(`__t.set(document.querySelector('[aria-label="Filter status"]'), '404'); __t.click('Apply')`);
  await waitFor('404 rows', `(()=>{const rows=[...document.querySelectorAll('[data-testid=req-table] tbody tr')];return rows.length>0 && rows.every(r=>r.children[4].innerText==='404')})()`, 20000);
  const reqAll = await js(`document.querySelector('[data-testid=req-table]').innerText`);
  step('7. filter request history (status 404); query secrets redacted', !reqAll.includes('SECRET123'));
  await js(`__t.set(document.querySelector('[aria-label="Filter status"]'), ''); __t.click('Apply')`);
  await sleep(800);
  const anyReq = await js(`document.querySelector('[data-testid=req-table]').innerText`);
  step('7b. sensitive query values redacted in the UI', anyReq.includes('token=[redacted]') && !anyReq.includes('SECRET123'));

  await menu('Filtered requests (CSV)');
  let csv;
  for (let i = 0; i < 40 && !csv; i++) { await sleep(250); const f = readdirSync(exportDir).find(n => n.startsWith('web-requests')); if (f) csv = readFileSync(join(exportDir, f), 'utf8'); }
  step('8. export CSV (timestamped, sampled flag, redacted, formula-safe)', !!csv && csv.includes('# generated_utc') && csv.includes('SAMPLED') && !csv.includes('SECRET123') && csv.includes('token=[redacted]'));
  await menu('Incident report (PDF)');
  let pdf;
  for (let i = 0; i < 60 && !pdf; i++) { await sleep(250); const f = readdirSync(exportDir).find(n => n.endsWith('.pdf')); if (f) pdf = readFileSync(join(exportDir, f)); }
  step('9. generate incident report (PDF)', !!pdf && pdf.subarray(0, 5).toString() === '%PDF-' && pdf.length > 5000, pdf ? `${pdf.length} bytes` : 'missing');

  await js(`__t.tab('Diagnosis')`);
  await waitFor('diagnosis', `document.querySelector('[data-testid=diagnosis]')?.innerText.includes('Findings')`, 20000);
  const diag = await js(`document.querySelector('[data-testid=diagnosis]').innerText`);
  step('9b. diagnosis with evidence/confidence/missing signals', /confidence|No findings/.test(diag) && diag.includes('Missing signals'));

  // Rotation (rename) while monitoring: the old file's tail is recovered, new file read from 0.
  appendFileSync(logA, line('198.51.100.250', '/before-rotate', 200));
  renameSync(logA, logA + '-20261116');
  writeFileSync(logA, line('198.51.100.251', '/after-rotate', 200));
  await js(`__t.tab('Sources')`);
  await waitFor('rotation seen', `/[1-9] rot\\./.test(document.querySelector('[data-testid=wm-sources]')?.innerText ?? '')`, 30000);
  await js(`__t.tab('Requests')`);
  await js(`__t.set(document.querySelector('[aria-label="Filter path"]'), 'rotate'); __t.click('Apply')`);
  await waitFor('both sides of rotation', `(()=>{const t=document.querySelector('[data-testid=req-table]').innerText;return t.includes('/before-rotate') && t.includes('/after-rotate')})()`, 20000);
  step('9c. log rotation handled (old-file remainder recovered, new file read)', true);
  await js(`__t.click('Clear')`);

  await js(`__t.click('Stop monitoring')`);
  await waitFor('stopped', `__t.text().includes('Monitoring is stopped') || __t.text().includes('Not running')`, 20000);
  step('10. stop monitoring cleanly', exitCode === null);
  await js(`__t.click('Start monitoring')`);
  await waitFor('running again', `document.querySelector('[data-testid=wm-state]')?.innerText.includes('Running')`, 20000);

  // SSH loss while monitoring → pause; reconnect → resume automatically from stored offsets.
  procs.a.kill();
  await waitFor('paused', `__t.text().includes('Paused — SSH disconnected') || __t.text().includes('Collection is paused')`, 120000);
  const before = await js(`parseInt(document.querySelector('[data-testid=wm-state]').innerText.match(/([0-9,]+) records ingested/)[1].replace(/,/g,''))`);
  startDevsshd('a', PORT_A);
  await sleep(1500);
  await waitFor('connect button', `!!__t.btn('Connect', __t.row('web-a'))`, 30000);
  await js(`__t.click('Connect', __t.row('web-a'))`);
  await waitFor('reconnected', `!!__t.btn('Disconnect', __t.row('web-a'))`, 30000);
  await js(`__t.nav('Web Traffic')`);
  await waitFor('resumed', `(()=>{const t=document.querySelector('[data-testid=wm-state]')?.innerText??'';const m=t.match(/([0-9,]+) records ingested/);return t.includes('Running') && m && parseInt(m[1].replace(/,/g,''))>${before}})()`, 60000);
  step('11. reconnect and resume (collector pauses on SSH loss, resumes from offsets)', true);

  // Second server profile with its own monitor; switch between them.
  await addAndConnect('web-b', PORT_B);
  await js(`document.querySelector('[aria-label="Web monitor for web-b"]').click()`);
  await configureMonitor(logB, null);
  await waitFor('b running', `document.querySelector('[data-testid=wm-state]')?.innerText.includes('Running')`, 30000);
  await waitFor('b data', `__t.text().includes('192.0.2.')`, 40000);
  const bText = await js(`__t.text()`);
  const ids = JSON.parse(readFileSync(join(dataDir, 'webmon.json'), 'utf8'));
  const monA = ids.find(c => c.sources[0].path === msys(logA));
  await js(`__t.set(document.querySelector('[aria-label="Monitor"]'), ${JSON.stringify(monA.id)})`);
  await waitFor('switched to a', `__t.text().includes('203.0.113.50') || __t.text().includes('198.51.100.')`, 20000);
  step('12. switch between server profiles (independent per-profile monitors)', ids.length === 2 && new Set(ids.map(c => c.profileId)).size === 2 && !bText.includes('203.0.113.50'));

  const bgBefore = await js(`getComputedStyle(document.body).backgroundColor`);
  await js(`__t.nav('Settings')`);
  await waitFor('appearance', `!!document.querySelector('[aria-label="Theme"]')`);
  const cur = await js(`document.documentElement.getAttribute('data-theme')`);
  const to = cur === 'dark' ? 'Light' : 'Dark';
  await js(`__t.click(${JSON.stringify(to)}, document.querySelector('[aria-label="Theme"]'))`);
  await waitFor('theme', `document.documentElement.getAttribute('data-theme') === ${JSON.stringify(to.toLowerCase())}`);
  await js(`__t.nav('Web Traffic')`);
  await waitFor('page after theme', `!!document.querySelector('[data-testid=wm-rps]')`, 20000);
  const bgAfter = await js(`getComputedStyle(document.body).backgroundColor`);
  await js(`__t.nav('Settings')`);
  await waitFor('appearance again', `!!document.querySelector('[aria-label="Theme"]')`);
  await js(`__t.click('System', document.querySelector('[aria-label="Theme"]'))`);
  await waitFor('system', `document.documentElement.getAttribute('data-theme-pref') === 'system'`);
  await js(`__t.nav('Web Traffic')`);
  await waitFor('page after system', `!!document.querySelector('[data-testid=wm-rps]')`, 20000);
  step('13. Light/Dark/System theme switching with the module open', bgBefore !== bgAfter && exitCode === null, `${bgBefore} -> ${bgAfter}`);

  await js(`__t.nav('Terminal')`);
  await waitFor('shell', `[...document.querySelectorAll('.xterm-rows')].some(r => r.innerText.includes('devsshd interactive shell'))`, 30000);
  step('14. existing SSH terminal still works alongside monitoring', true);

  const histDir = join(dataDir, 'webmon');
  const evFiles = existsSync(histDir) ? readdirSync(histDir).flatMap(d => readdirSync(join(histDir, d))) : [];
  step('history/events persisted locally (redacted aggregates only)', evFiles.some(f => f.startsWith('events-')) && evFiles.some(f => f.startsWith('health-')));
  const log = readFileSync(join(dataDir, 'logs', 'serverpilot.log'), 'utf8');
  step('15. no native crash; diagnostic log has collector lifecycle, no secrets', exitCode === null && /collector start/.test(log) && /collector stop/.test(log) && !log.includes(PW) && !stderr.includes('panicked'));
} catch (e) {
  console.log(`ERROR ${e.message}`);
  results.push({ name: 'run', ok: false });
} finally {
  clearInterval(traffic);
  await sleep(500);
  const alive = exitCode === null;
  try { execFileSync('powershell', ['-NoProfile', '-Command', `$p=Get-Process -Id ${app.pid} -ErrorAction SilentlyContinue; if($p){[void]$p.CloseMainWindow(); if(-not $p.WaitForExit(15000)){$p.Kill()}}`], { stdio: 'ignore' }); } catch { /* ignore */ }
  for (const p of Object.values(procs)) try { p.kill(); } catch { /* ignore */ }
  http.close();
  await sleep(500);
  try {
    if (existsSync(join(dataDir, 'profiles.json'))) for (const p of JSON.parse(readFileSync(join(dataDir, 'profiles.json'), 'utf8'))) execFileSync('cmd', ['/c', `cmdkey /delete:"${p.id}:password.ServerPilot Studio"`], { stdio: 'ignore', windowsVerbatimArguments: true });
  } catch { /* not present */ }
  if (stderr.trim()) console.log('--- app stderr ---\n' + stderr.trim().split(/\r?\n/).slice(0, 40).join('\n'));
  const failed = results.filter(r => !r.ok).length;
  console.log(`\n${results.length - failed} passed, ${failed} failed; process alive at end: ${alive}; exit code: ${exitCode === null ? 'n/a (closed by test)' : `0x${(exitCode >>> 0).toString(16)}`}; work dir ${work}`);
  clearInterval(keepAlive);
  process.exit(failed ? 1 : 0);
}
