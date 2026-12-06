import { useMemo, useRef, useState } from 'react';

export interface Series { name: string; color: string; points: [number, number | null][] }

const W = 640, H = 200, PAD_L = 52, PAD_R = 12, PAD_T = 12, PAD_B = 26;

/** Splits a series into connected runs: breaks on nulls and on time gaps larger than `gapSecs`. */
export function segments(points: [number, number | null][], gapSecs: number): [number, number][][] {
  const out: [number, number][][] = [];
  let run: [number, number][] = [];
  let prevTs: number | undefined;
  for (const [t, v] of points) {
    const gap = prevTs !== undefined && t - prevTs > gapSecs;
    if (v == null || gap) { if (run.length) out.push(run); run = []; }
    if (v != null) run.push([t, v]);
    prevTs = t;
  }
  if (run.length) out.push(run);
  return out;
}

export function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

/** Lightweight responsive SVG line chart (no external chart library). Real samples only; gaps are shown as breaks. */
export function LineChart({ title, series, from, to, yMax, format, gapSecs, height = H }: {
  title: string; series: Series[]; from: number; to: number; yMax?: number; format: (v: number) => string; gapSecs: number; height?: number;
}) {
  const [hover, setHover] = useState<number>();
  const svg = useRef<SVGSVGElement>(null);
  const max = useMemo(() => yMax ?? niceMax(Math.max(0, ...series.flatMap(s => s.points.map(p => p[1] ?? 0))) * 1.1), [series, yMax]);
  const span = Math.max(1, to - from);
  const x = (t: number) => PAD_L + ((t - from) / span) * (W - PAD_L - PAD_R);
  const y = (v: number) => PAD_T + (1 - Math.min(v, max) / max) * (height - PAD_T - PAD_B);
  const hasData = series.some(s => s.points.some(p => p[1] != null));
  const ticks = [0, 0.25, 0.5, 0.75, 1].map(f => from + f * span);
  const fmtTime = (t: number) => new Date(t * 1000).toLocaleTimeString([], span > 86400 ? { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit' });

  const nearest = useMemo(() => {
    if (hover === undefined) return undefined;
    return series.map(s => {
      let best: [number, number | null] | undefined;
      for (const p of s.points) if (!best || Math.abs(p[0] - hover) < Math.abs(best[0] - hover)) best = p;
      return { s, p: best };
    });
  }, [hover, series]);

  const onMove = (e: React.MouseEvent) => {
    const r = svg.current!.getBoundingClientRect();
    const px = ((e.clientX - r.left) / r.width) * W;
    if (px < PAD_L || px > W - PAD_R) { setHover(undefined); return; }
    setHover(from + ((px - PAD_L) / (W - PAD_L - PAD_R)) * span);
  };

  return (
    <figure className="chart" aria-label={title}>
      <figcaption><strong>{title}</strong>
        <span className="legend">{series.map(s => <span key={s.name}><i style={{ background: s.color }} />{s.name}</span>)}</span>
      </figcaption>
      <svg ref={svg} viewBox={`0 0 ${W} ${height}`} preserveAspectRatio="none" role="img" tabIndex={0} onMouseMove={onMove} onMouseLeave={() => setHover(undefined)}>
        {[0, 0.5, 1].map(f => (
          <g key={f}>
            <line x1={PAD_L} x2={W - PAD_R} y1={y(max * f)} y2={y(max * f)} className="grid-line" />
            <text x={PAD_L - 6} y={y(max * f) + 4} className="axis" textAnchor="end">{format(max * f)}</text>
          </g>
        ))}
        {ticks.map(t => <text key={t} x={x(t)} y={height - 8} className="axis" textAnchor="middle">{fmtTime(t)}</text>)}
        {series.map(s => segments(s.points.filter(p => p[0] >= from && p[0] <= to), gapSecs).map((run, i) =>
          run.length === 1
            ? <circle key={`${s.name}${i}`} cx={x(run[0][0])} cy={y(run[0][1])} r={2.5} style={{ fill: s.color }} />
            : <polyline key={`${s.name}${i}`} fill="none" style={{ stroke: s.color }} strokeWidth={1.8} vectorEffect="non-scaling-stroke" points={run.map(([t, v]) => `${x(t)},${y(v)}`).join(' ')} />,
        ))}
        {hover !== undefined && <line x1={x(hover)} x2={x(hover)} y1={PAD_T} y2={height - PAD_B} className="hover-line" />}
        {!hasData && <text x={W / 2} y={height / 2} textAnchor="middle" className="axis">No samples recorded in this window</text>}
      </svg>
      {nearest && nearest.some(n => n.p) && (
        <div className="chart-tip">{fmtTime(nearest[0].p?.[0] ?? hover!)} · {nearest.map(n => <span key={n.s.name} style={{ color: n.s.color }}>{n.s.name}: {n.p?.[1] == null ? 'n/a' : format(n.p[1])} </span>)}</div>
      )}
    </figure>
  );
}
