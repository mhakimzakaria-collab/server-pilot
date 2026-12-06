// Timestamp extraction for client-side time filtering of log windows.
const MONTHS: Record<string, number> = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

/** Parses the leading timestamp of common formats: ISO-8601, syslog ("Nov 14 13:45:01"), Apache/Nginx ("[14/Nov/2026:13:45:01 +0000]"). */
export function parseLogTime(line: string, referenceYear = new Date().getFullYear()): number | null {
  let m = line.match(/^\[?(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})/);
  if (m) return new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]).getTime();
  m = line.match(/^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})/);
  if (m && MONTHS[m[1].toLowerCase()] !== undefined) return new Date(referenceYear, MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]).getTime();
  m = line.match(/\[(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})/);
  if (m && MONTHS[m[2].toLowerCase()] !== undefined) return new Date(+m[3], MONTHS[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6]).getTime();
  m = line.match(/^\[(?:[A-Z][a-z]{2}) ([A-Z][a-z]{2}) (\d{2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)? (\d{4})\]/); // Apache error_log
  if (m && MONTHS[m[1].toLowerCase()] !== undefined) return new Date(+m[6], MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]).getTime();
  return null;
}

/** Keeps lines inside [from, to]. Lines without a timestamp inherit the previous line's time (multi-line entries). */
export function filterByTime(lines: string[], from?: number, to?: number): string[] {
  if (from == null && to == null) return lines;
  let last: number | null = null;
  return lines.filter(l => {
    const t = parseLogTime(l) ?? last;
    last = t;
    if (t == null) return false;
    return (from == null || t >= from) && (to == null || t <= to);
  });
}
