// Web incident report (PDF). Built only from collected data; states its evidence, gaps and limitations.
import { jsPDF } from 'jspdf';
import { autoTable } from 'jspdf-autotable';
import { BRAND } from '../brand.generated';
import { chart } from '../reports/healthReport';
import type { Alert, Diagnosis, HealthSample, IpDetail, MonitorStatus, SourceState, Summary } from './api';

export interface WebReportInput {
  server: string;
  environment: string;
  monitor: string;
  vhost: string;
  windowLabel: string;
  summary: Summary;
  status: MonitorStatus;
  diagnosis?: Diagnosis;
  gaps: { from: number; to: number }[];
  historySummary?: Summary;
  alerts: Alert[];
  ip?: { ip: string; detail: IpDetail };
  sources: SourceState[];
  health: HealthSample[];
}

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '—');
const pct = (v?: number | null) => (v == null ? 'n/a' : `${(v * 100).toFixed(1)}%`);
const tz = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'local time';
const HEAD: [number, number, number] = [33, 51, 84];
type Doc = jsPDF & { lastAutoTable: { finalY: number } };

export function buildWebReport(i: WebReportInput): jsPDF {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' }) as Doc;
  const pageW = doc.internal.pageSize.getWidth();
  const m = 15;
  const generated = Math.floor(Date.now() / 1000);
  const s = i.summary;
  doc.setFontSize(18); doc.setTextColor(20); doc.text('Web Incident Summary', m, 20);
  doc.setFontSize(9); doc.setTextColor(90);
  doc.text(`${i.monitor} · ${i.server} · environment: ${i.environment} · ${i.vhost}`, m, 27);
  doc.text(`Generated ${fmt(generated)} (${tz()}) · live window: ${i.windowLabel} (${fmt(s.from)} – ${fmt(s.to)}, server log time)`, m, 32);
  doc.text(`Data through ${fmt(i.status.dataThrough)} · monitor state: ${i.status.state}${i.status.stale ? ' (STALE)' : ''} · SSH ${i.status.sshConnected ? 'connected' : 'NOT connected'}`, m, 37);

  let y = 43;
  if (i.diagnosis) {
    doc.setFontSize(12); doc.setTextColor(20); doc.text(`Diagnosis: ${i.diagnosis.headline}`, m, y);
    autoTable(doc, {
      startY: y + 2, head: [['Finding', 'Severity', 'Confidence', 'Evidence']], theme: 'grid', styles: { fontSize: 8, cellWidth: 'wrap' }, headStyles: { fillColor: HEAD },
      columnStyles: { 3: { cellWidth: 100 } },
      body: i.diagnosis.findings.length ? i.diagnosis.findings.map(f => [f.title, f.severity, f.confidence, f.evidence.filter(Boolean).join('\n')]) : [['No findings', '', '', 'No thresholds exceeded in available signals']],
    });
    y = doc.lastAutoTable.finalY + 4;
    if (i.diagnosis.missingSignals.length) {
      doc.setFontSize(8); doc.setTextColor(90);
      const lines = doc.splitTextToSize(`Missing signals: ${i.diagnosis.missingSignals.join(' · ')}`, pageW - 2 * m);
      doc.text(lines, m, y + 3); y += 3 + lines.length * 3.5;
    }
  }
  doc.setTextColor(20);
  autoTable(doc, {
    startY: y + 3, head: [['Metric (live window)', 'Value']], theme: 'grid', styles: { fontSize: 9 }, headStyles: { fillColor: HEAD },
    body: [
      ['Requests (primary sources)', `${s.requests.toLocaleString()} · ${s.rps.toFixed(2)}/s avg · ${s.rpm.toFixed(0)}/min · peak ${s.peakRps}/s`],
      ['Status codes', `2xx ${s.status[2]} · 3xx ${s.status[3]} · 4xx ${s.status[4]} · 5xx ${s.status[5]} · other ${s.status[0] + s.status[1]}`],
      ['5xx error rate / 4xx rate', `${pct(s.errorRate)} / ${pct(s.clientErrorRate)}`],
      ['Unique client IPs', `${s.uniqueIps}${s.uniqueIpsCapped ? '+ (capped, lower bound)' : ''}`],
      ['Response time', s.duration ? `avg ${s.duration.avgMs.toFixed(0)} ms · p50 ≤${s.duration.p50Ms} ms · p95 ≤${s.duration.p95Ms} ms · max ${s.duration.maxMs.toFixed(0)} ms` : 'Not available (log format has no duration field)'],
      ['Error-log lines', `${s.errorLines} ${s.errorCategories.length ? `(${s.errorCategories.map(([c, n]) => `${c} ${n}`).join(', ')})` : ''}`],
      ['Excluded / suppressed', `${s.supplementary} supplementary-source lines excluded · ${s.duplicates} cross-source duplicates suppressed`],
      ['Completeness', `${s.partialMinutes} possibly incomplete minute(s); investigation data is SAMPLED from the most recent ${i.status.ringCapacity.toLocaleString()} records`],
    ],
  });
  y = doc.lastAutoTable.finalY + 8;
  const from = s.from - 60, to = s.to;
  if (s.series.length >= 1) {
    chart(doc, m + 10, y + 4, pageW - 2 * m - 10, 34, 'Requests per minute (5xx in red)', from, to,
      [{ name: 'requests', color: [47, 125, 255], points: s.series.map(p => [p.ts + 30, p.requests] as [number, number]) }, { name: '5xx', color: [200, 40, 60], points: s.series.map(p => [p.ts + 30, p.s5] as [number, number]) }], undefined, v => v.toFixed(0));
    y += 48;
  }
  if (i.health.some(h => h.status || h.tcp)) {
    const hf = Math.min(...i.health.map(h => h.ts)), ht = Math.max(...i.health.map(h => h.ts));
    chart(doc, m + 10, y + 4, pageW - 2 * m - 10, 30, 'Busy workers and TCP connections (snapshots)', hf, Math.max(ht, hf + 60),
      [{ name: 'busy workers', color: [140, 90, 220], points: i.health.map(h => [h.ts, h.status?.busyWorkers ?? null] as [number, number | null]) }, { name: 'TCP', color: [26, 160, 120], points: i.health.map(h => [h.ts, h.tcp?.total ?? null] as [number, number | null]) }], undefined, v => v.toFixed(0));
    y += 44;
  }

  doc.addPage();
  doc.setFontSize(12); doc.text('Top client IPs', m, 18);
  autoTable(doc, { startY: 20, head: [['IP', 'Requests', 'Share', '4xx', '5xx', '404']], theme: 'striped', styles: { fontSize: 8 }, headStyles: { fillColor: HEAD }, body: s.topIps.slice(0, 15).map(r => [r.ip, r.requests, pct(r.share), r.e4, r.e5, r.nf]) });
  y = doc.lastAutoTable.finalY + 6;
  doc.text('Top error-producing URLs', m, y);
  autoTable(doc, { startY: y + 2, head: [['Path', '5xx', '4xx', 'Total']], theme: 'striped', styles: { fontSize: 8 }, headStyles: { fillColor: HEAD }, columnStyles: { 0: { cellWidth: 120 } }, body: s.topErrorPaths.slice(0, 15).map(p => [p.path, p.e5, p.e4, p.requests]) });
  y = doc.lastAutoTable.finalY + 6;
  if (i.ip) {
    const r = i.ip.detail.row;
    doc.text(`Selected IP investigation: ${i.ip.ip}`, m, y);
    autoTable(doc, {
      startY: y + 2, theme: 'grid', styles: { fontSize: 8 }, columnStyles: { 1: { cellWidth: 130 } },
      body: r ? [
        ['Requests', `${r.requests} (${r.rpm.toFixed(1)}/min), first ${fmt(r.firstSeen)}, last ${fmt(r.lastSeen)}`],
        ['Status', `2xx ${r.status[2]} · 3xx ${r.status[3]} · 4xx ${r.status[4]} · 5xx ${r.status[5]} · 404 ${r.notFound} · 401/403 ${r.authFailures}`],
        ['Burst', `max ${r.max10s} in 10 s · ${r.distinctPaths} distinct paths`],
        ['Evidence labels', r.labels.length ? r.labels.map(l => `${l.label}: ${l.evidence}`).join('\n') : 'none (volume alone is not treated as suspicious)'],
        ['Top URLs', i.ip.detail.topPaths.slice(0, 8).map(([p, n]) => `${p} (${n})`).join('\n')],
        ['User-Agents', i.ip.detail.userAgents.slice(0, 4).map(([u, n]) => `${u} (${n})`).join('\n')],
      ] : [['', 'No matching requests in memory.']],
    });
    y = doc.lastAutoTable.finalY + 6;
  }
  doc.text('Alerts', m, y);
  autoTable(doc, { startY: y + 2, head: [['First', 'Severity', 'Alert', 'Message', 'Resolved']], theme: 'striped', styles: { fontSize: 7 }, headStyles: { fillColor: HEAD }, body: i.alerts.slice(0, 25).map(a => [fmt(a.firstTs), a.severity, a.title, a.message, a.resolvedTs ? fmt(a.resolvedTs) : 'ongoing']) });
  y = doc.lastAutoTable.finalY + 6;
  doc.text('Monitoring gaps (last hour or more of saved history)', m, y);
  autoTable(doc, { startY: y + 2, theme: 'plain', styles: { fontSize: 8 }, body: i.gaps.length ? i.gaps.slice(0, 30).map(g => [`${fmt(g.from)} – ${fmt(g.to)}`, `${((g.to - g.from) / 60).toFixed(0)} min without data (not zero traffic)`]) : [['No gaps', '']] });
  y = doc.lastAutoTable.finalY + 6;
  doc.text('Log sources', m, y);
  autoTable(doc, { startY: y + 2, head: [['Source', 'Role', 'Status', 'Parsed', 'Rejected', 'Rotations', 'Last error']], theme: 'striped', styles: { fontSize: 7 }, headStyles: { fillColor: HEAD }, body: i.sources.map(x => [`${x.label}\n${x.path}`, x.role, x.status, x.recordsParsed, x.recordsRejected, x.rotations, x.lastError ?? '']) });
  y = doc.lastAutoTable.finalY + 6;
  doc.setFontSize(8); doc.setTextColor(90);
  const limits = [
    'Evidence and limitations: counts come from the configured primary access logs (event time = request time logged by the server). Logs carry no request id, so cross-source deduplication is best effort.',
    'IP attribution uses the TCP peer unless the peer is a configured trusted proxy; forwarded headers from untrusted peers are ignored.',
    'Worker utilization is shown only when MaxRequestWorkers is known. A successful local probe does not prove public internet availability.',
    'Labels such as "High request rate" describe observed patterns only and are not a maliciousness verdict. ServerPilot performs no blocking or remediation.',
    'Sensitive query parameters and opaque path tokens are redacted; raw log lines are not included.',
  ];
  doc.text(doc.splitTextToSize(limits.join(' '), pageW - 2 * m), m, Math.min(y + 2, 260));
  const pages = doc.getNumberOfPages();
  for (let p = 1; p <= pages; p++) {
    doc.setPage(p); doc.setFontSize(8); doc.setTextColor(140);
    doc.text(`${BRAND.displayName} · Web incident summary · ${fmt(generated)} · page ${p} of ${pages}`, pageW / 2, 290, { align: 'center' });
  }
  return doc;
}

export function webReportBase64(doc: jsPDF): string {
  return doc.output('datauristring').split(',')[1];
}
