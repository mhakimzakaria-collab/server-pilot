// Client-side cron validation for immediate feedback. The backend re-validates authoritatively.
const KEYWORDS = ['@reboot', '@yearly', '@annually', '@monthly', '@weekly', '@daily', '@midnight', '@hourly'];
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
const FIELDS: [string, number, number, string[]][] = [
  ['minute', 0, 59, []], ['hour', 0, 23, []], ['day of month', 1, 31, []], ['month', 1, 12, MONTHS], ['day of week', 0, 7, DAYS],
];

function fieldOk(field: string, min: number, max: number, names: string[]): boolean {
  return field.split(',').every(part => {
    const [range, step] = part.split('/');
    if (step !== undefined && (!/^\d+$/.test(step) || Number(step) === 0 || Number(step) > Math.max(max, 1))) return false;
    if (range === '*') return true;
    const ok = (v: string) => (/^\d+$/.test(v) && Number(v) >= min && Number(v) <= max) || names.includes(v.toLowerCase());
    const bounds = range.split('-');
    return bounds.length === 1 ? ok(bounds[0]) : bounds.length === 2 && ok(bounds[0]) && ok(bounds[1]);
  });
}

/** Returns an error message, or null when the line is a valid crontab job. */
export function validateCronLine(line: string): string | null {
  const t = line.trim();
  if (/[\r\n]/.test(t)) return 'Cron entries must be a single line.';
  if (t.startsWith('@')) {
    const [kw, ...rest] = t.split(/\s+/);
    if (!KEYWORDS.includes(kw)) return `Unknown schedule keyword ${kw}.`;
    return rest.join(' ').trim() ? null : 'A command is required.';
  }
  const parts = t.split(/\s+/);
  if (parts.length < 6) return 'Use five schedule fields followed by a command.';
  for (let i = 0; i < 5; i++) {
    const [name, min, max, names] = FIELDS[i];
    if (!fieldOk(parts[i], min, max, names)) return `Invalid ${name} field "${parts[i]}" (allowed ${min}-${max}).`;
  }
  return null;
}

export function describeCron(schedule: string): string {
  const s = schedule.trim();
  const named: Record<string, string> = {
    '@reboot': 'At boot', '@hourly': 'Every hour', '@daily': 'Every day at 00:00', '@midnight': 'Every day at 00:00',
    '@weekly': 'Every Sunday at 00:00', '@monthly': 'First day of every month at 00:00', '@yearly': 'Every 1 January at 00:00', '@annually': 'Every 1 January at 00:00',
  };
  if (named[s]) return named[s];
  if (validateCronLine(`${s} x`)) return '';
  const [m, h, dom, mon, dow] = s.split(/\s+/);
  let text = m === '*' && h === '*' ? 'Every minute'
    : h === '*' && m.startsWith('*/') ? `Every ${m.slice(2)} minutes`
    : h === '*' ? `At minute ${m} of every hour`
    : /^\d+$/.test(m) && /^\d+$/.test(h) ? `At ${h.padStart(2, '0')}:${m.padStart(2, '0')}`
    : `Minute ${m}, hour ${h}`;
  if (dom !== '*') text += `, day-of-month ${dom}`;
  if (mon !== '*') text += `, month ${mon}`;
  if (dow !== '*') text += `, weekday ${dow}`;
  return text;
}
