import { describe, expect, it } from 'vitest';
import { buildHealthReport, healthWarnings, reportBase64 } from './healthReport';
import { niceMax, segments } from '../components/LineChart';
import type { Dashboard, MetricSample } from '../api';

const dash: Dashboard = {
  hostname: 'web01', os: 'CentOS Linux 7 (Core)', kernel: '3.10.0', arch: 'x86_64', uptimeSeconds: 7200, loadAverage: [0.5, 0.4, 0.3], cpuCount: 2,
  cpuPercent: 95.2, memTotalKb: 1000, memUsedKb: 850, memAvailableKb: 150, swapTotalKb: 0, swapUsedKb: 0,
  disks: [{ filesystem: '/dev/sda1', mount: '/', totalKb: 1000, usedKb: 920, availableKb: 80, percent: 92 }],
  interfaces: [{ name: 'eth0', rxBytes: 1, txBytes: 2, addresses: ['10.0.0.5/24'] }],
  processTotal: 100, processRunning: 2, processSleeping: 98, processZombie: 0, topProcesses: [], collectedAt: 1_794_700_800,
};
const sample = (ts: number, cpu: number): MetricSample => ({ ts, cpuPercent: cpu, memPercent: 50, memUsedKb: 1, memTotalKb: 2, swapPercent: null, load1: 1, load5: 1, load15: 1, rootDiskPercent: 92, maxDiskPercent: 92, rxTotal: 0, txTotal: 0, rxBps: 100, txBps: 50 });

describe('health report', () => {
  it('flags real threshold breaches only', () => {
    const w = healthWarnings(dash).map(x => `${x.level}:${x.text}`);
    expect(w).toContain('critical:CPU utilization 95.2%');
    expect(w).toContain('warning:Memory utilization 85.0%');
    expect(w).toContain('critical:Filesystem / at 92%');
    expect(healthWarnings({ ...dash, cpuPercent: 10, memUsedKb: 100, disks: [] })).toEqual([]);
  });
  it('produces a valid multi-page PDF with and without history', () => {
    const withHistory = buildHealthReport({ dashboard: dash, connection: 'admin@web01:22', environment: 'production', samples: [sample(1_794_700_000, 20), sample(1_794_700_300, 40)], windowFrom: 1_794_699_900, windowTo: 1_794_700_800, historyFirst: 1_794_700_000, historyLast: 1_794_700_300 });
    const bytes = atob(reportBase64(withHistory));
    expect(bytes.startsWith('%PDF-')).toBe(true);
    expect(withHistory.getNumberOfPages()).toBeGreaterThanOrEqual(2);
    expect(bytes).not.toMatch(/password|secret|token/i);
    const empty = buildHealthReport({ dashboard: dash, connection: 'x@y:22', environment: 'test', samples: [], windowFrom: 0, windowTo: 1 });
    expect(atob(reportBase64(empty)).startsWith('%PDF-')).toBe(true);
  });
});

describe('chart helpers', () => {
  it('breaks lines on nulls and time gaps, never interpolates', () => {
    expect(segments([[0, 1], [10, 2], [20, null], [30, 3], [500, 4]], 60)).toEqual([[[0, 1], [10, 2]], [[30, 3]], [[500, 4]]]);
  });
  it('picks readable axis maxima', () => {
    expect(niceMax(0)).toBe(1);
    expect(niceMax(73)).toBe(100);
    expect(niceMax(1200)).toBe(2000);
  });
});
