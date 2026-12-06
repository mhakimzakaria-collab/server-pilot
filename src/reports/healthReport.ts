// Server health report (PDF). Built entirely from real collected data; no credentials or configuration
// values are included. Charts are drawn with native PDF vector lines from recorded samples.
import { jsPDF } from 'jspdf';
import { autoTable } from 'jspdf-autotable';
import type { Dashboard, MetricSample } from '../api';
import { formatBytes, formatUptime } from '../api';

export interface ReportInput {
  dashboard: Dashboard;
  connection: string;       // user@host:port
  environment: string;
  samples: MetricSample[];  // samples in the selected window (may be empty)
  windowFrom: number;
  windowTo: number;
  historyFirst?: number | null;
  historyLast?: number | null;
}

export interface Warning { level: 'warning' | 'critical'; text: string }

export function healthWarnings(d: Dashboard): Warning[] {
  const w: Warning[] = [];
  if (d.cpuPercent != null && d.cpuPercent >= 90) w.push({ level: 'critical', text: `CPU utilization ${d.cpuPercent.toFixed(1)}%` });
  else if (d.cpuPercent != null && d.cpuPercent >= 75) w.push({ level: 'warning', text: `CPU utilization ${d.cpuPercent.toFixed(1)}%` });
  const mem = d.memTotalKb ? (d.memUsedKb / d.memTotalKb) * 100 : 0;
  if (mem >= 90) w.push({ level: 'critical', text: `Memory utilization ${mem.toFixed(1)}%` });
  else if (mem >= 80) w.push({ level: 'warning', text: `Memory utilization ${mem.toFixed(1)}%` });
  if (d.swapTotalKb && d.swapUsedKb / d.swapTotalKb >= 0.5) w.push({ level: 'warning', text: `Swap usage ${((d.swapUsedKb / d.swapTotalKb) * 100).toFixed(0)}%` });
  for (const disk of d.disks) {
    if (disk.percent >= 90) w.push({ level: 'critical', text: `Filesystem ${disk.mount} at ${disk.percent}%` });
    else if (disk.percent >= 80) w.push({ level: 'warning', text: `Filesystem ${disk.mount} at ${disk.percent}%` });
  }
  if (d.cpuCount && d.loadAverage[0] > d.cpuCount * 2) w.push({ level: 'warning', text: `Load average ${d.loadAverage[0].toFixed(2)} exceeds 2x CPU cores (${d.cpuCount})` });
  if (d.processZombie > 0) w.push({ level: 'warning', text: `${d.processZombie} zombie process(es)` });
  return w;
}

const fmtTs = (t: number) => new Date(t * 1000).toLocaleString();
const tz = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'local time';

export function chart(doc: jsPDF, x: number, y: number, w: number, h: number, title: string, from: number, to: number,
  series: { name: string; color: [number, number, number]; points: [number, number | null][] }[], yMax: number | undefined, fmt: (v: number) => string) {
  doc.setFontSize(10); doc.setTextColor(30); doc.text(title, x, y - 3);
  const values = series.flatMap(s => s.points.map(p => p[1] ?? 0));
  const max = yMax ?? Math.max(1, ...values) * 1.1;
  doc.setDrawColor(200); doc.setLineWidth(0.2);
  for (const f of [0, 0.5, 1]) { const yy = y + h - f * h; doc.line(x, yy, x + w, yy); doc.setFontSize(7); doc.setTextColor(110); doc.text(fmt(max * f), x - 2, yy + 1, { align: 'right' }); }
  const span = Math.max(1, to - from);
  doc.setFontSize(7);
  for (const f of [0, 0.5, 1]) doc.text(new Date((from + f * span) * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), x + f * w, y + h + 4, { align: f === 0 ? 'left' : f === 1 ? 'right' : 'center' });
  let lx = x + w;
  for (const s of [...series].reverse()) {
    doc.setTextColor(...s.color); const tw = doc.getTextWidth(s.name); lx -= tw + 6; doc.text(s.name, lx, y - 3);
  }
  for (const s of series) {
    doc.setDrawColor(...s.color); doc.setLineWidth(0.5);
    let prev: [number, number] | undefined; let prevT: number | undefined;
    for (const [t, v] of s.points) {
      if (v == null || (prevT !== undefined && t - prevT > 600)) { prev = undefined; prevT = t; continue; }
      const px = x + ((t - from) / span) * w, py = y + h - (Math.min(v, max) / max) * h;
      if (prev) doc.line(prev[0], prev[1], px, py);
      prev = [px, py]; prevT = t;
    }
  }
  doc.setTextColor(30);
}

export function buildHealthReport(input: ReportInput): jsPDF {
  const { dashboard: d } = input;
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const margin = 15;
  const generated = Math.floor(Date.now() / 1000);

  doc.setFontSize(18); doc.setTextColor(20); doc.text('Server Health Report', margin, 20);
  doc.setFontSize(10); doc.setTextColor(90);
  doc.text(`${d.hostname} · ${input.connection} · environment: ${input.environment}`, margin, 27);
  doc.text(`Generated ${fmtTs(generated)} (${tz()}) · snapshot collected ${fmtTs(d.collectedAt)}`, margin, 32);

  const warnings = healthWarnings(d);
  autoTable(doc, {
    startY: 38, head: [['Item', 'Value']], theme: 'grid', styles: { fontSize: 9 }, headStyles: { fillColor: [33, 51, 84] },
    body: [
      ['Operating system', d.os], ['Kernel / architecture', `${d.kernel} / ${d.arch}`], ['Uptime', formatUptime(d.uptimeSeconds)],
      ['CPU', `${d.cpuCount} core(s), utilization ${d.cpuPercent != null ? d.cpuPercent.toFixed(1) + '%' : 'n/a'}`],
      ['Load average (1/5/15)', d.loadAverage.map(l => l.toFixed(2)).join(' / ')],
      ['Memory', `${formatBytes(d.memUsedKb * 1024)} used of ${formatBytes(d.memTotalKb * 1024)} (${d.memTotalKb ? ((d.memUsedKb / d.memTotalKb) * 100).toFixed(1) : '0'}%)`],
      ['Swap', d.swapTotalKb ? `${formatBytes(d.swapUsedKb * 1024)} used of ${formatBytes(d.swapTotalKb * 1024)}` : 'none configured'],
      ['Processes', `${d.processTotal} total, ${d.processRunning} running, ${d.processZombie} zombie`],
    ],
  });

  let y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 8;
  doc.setFontSize(12); doc.setTextColor(20); doc.text('Warnings', margin, y); y += 2;
  autoTable(doc, {
    startY: y, theme: 'plain', styles: { fontSize: 9 },
    body: warnings.length ? warnings.map(w => [w.level === 'critical' ? 'CRITICAL' : 'Warning', w.text]) : [['OK', 'No utilization thresholds exceeded at snapshot time (CPU ≥75%, memory ≥80%, filesystem ≥80%).']],
    didParseCell: data => { if (data.column.index === 0 && data.cell.raw === 'CRITICAL') data.cell.styles.textColor = [190, 30, 50]; },
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 8;
  doc.setFontSize(12); doc.text('Filesystems', margin, y);
  autoTable(doc, {
    startY: y + 2, head: [['Mount', 'Device', 'Used', 'Size', 'Use %']], theme: 'striped', styles: { fontSize: 8 }, headStyles: { fillColor: [33, 51, 84] },
    body: d.disks.map(x => [x.mount, x.filesystem, formatBytes(x.usedKb * 1024), formatBytes(x.totalKb * 1024), `${x.percent}%`]),
  });
  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 8;
  doc.setFontSize(12); doc.text('Network interfaces', margin, y);
  autoTable(doc, {
    startY: y + 2, head: [['Interface', 'Addresses', 'RX since boot', 'TX since boot']], theme: 'striped', styles: { fontSize: 8 }, headStyles: { fillColor: [33, 51, 84] },
    body: d.interfaces.map(i => [i.name, i.addresses.join(', ') || '—', formatBytes(i.rxBytes), formatBytes(i.txBytes)]),
  });

  // Charts page (only with real history).
  doc.addPage();
  doc.setFontSize(14); doc.text('Recorded history', margin, 20);
  doc.setFontSize(9); doc.setTextColor(90);
  const n = input.samples.length;
  doc.text(`Window: ${fmtTs(input.windowFrom)} – ${fmtTs(input.windowTo)} (${tz()}) · ${n} sample(s) in window`, margin, 26);
  doc.text(input.historyFirst ? `History available locally from ${fmtTs(input.historyFirst)} to ${fmtTs(input.historyLast!)}` : 'No local history recorded for this server yet.', margin, 31);
  doc.setTextColor(30);
  if (n >= 2) {
    const s = input.samples, w = pageW - margin * 2 - 10, h = 38, x = margin + 10;
    const pts = (f: (m: MetricSample) => number | null | undefined) => s.map(m => [m.ts, f(m) ?? null] as [number, number | null]);
    chart(doc, x, 42, w, h, 'CPU utilization (%)', input.windowFrom, input.windowTo, [{ name: 'CPU', color: [47, 125, 255], points: pts(m => m.cpuPercent) }], 100, v => `${v.toFixed(0)}%`);
    chart(doc, x, 96, w, h, 'Memory / swap (%)', input.windowFrom, input.windowTo, [{ name: 'Memory', color: [26, 160, 120], points: pts(m => m.memPercent) }, { name: 'Swap', color: [200, 140, 20], points: pts(m => m.swapPercent) }], 100, v => `${v.toFixed(0)}%`);
    chart(doc, x, 150, w, h, 'Load average', input.windowFrom, input.windowTo, [{ name: 'load1', color: [140, 90, 220], points: pts(m => m.load1) }, { name: 'load15', color: [120, 120, 120], points: pts(m => m.load15) }], undefined, v => v.toFixed(1));
    chart(doc, x, 204, w, h, 'Network throughput (bytes/s, from counter deltas)', input.windowFrom, input.windowTo, [{ name: 'RX', color: [26, 160, 120], points: pts(m => m.rxBps) }, { name: 'TX', color: [47, 125, 255], points: pts(m => m.txBps) }], undefined, v => formatBytes(v));
  } else {
    doc.text('Not enough samples for charts. Keep the dashboard open or enable background monitoring to record history.', margin, 42);
  }

  // Limitations
  doc.setFontSize(9); doc.setTextColor(90);
  const notes = [
    'Data collection: agentless over SSH from /proc, df and ps at the times shown. Samples are recorded only while monitoring was active; gaps mean no data, not zero.',
    'Network throughput is computed from interface counter deltas between consecutive samples; resets and gaps produce no value.',
    'This report contains no credentials or configuration values.',
  ];
  doc.text(doc.splitTextToSize(notes.join(' '), pageW - margin * 2), margin, 255);

  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i++) {
    doc.setPage(i); doc.setFontSize(8); doc.setTextColor(140);
    doc.text(`ServerPilot Studio · ${d.hostname} · page ${i} of ${pages}`, pageW / 2, 290, { align: 'center' });
  }
  return doc;
}

export function reportBase64(doc: jsPDF): string {
  return doc.output('datauristring').split(',')[1];
}
