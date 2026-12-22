import { paint } from './color.ts';
import type { Finding, Reason } from './score.ts';
import type { Report } from './scan.ts';
import { clean } from './text.ts';

/** The verdict and the counts on one line: stderr with `--json -`, and the GitHub step summary. */
export function summaryLine(report: Report, color = false): string {
  const c = paint(color);
  const s = report.summary;
  const policy = typeof report.failOn === 'number' ? `score >= ${report.failOn}` : report.failOn;
  const parts = [
    `${s.checked} package(s) checked`,
    ...(s.notChecked > 0 ? [`${s.notChecked} not checked`] : []),
    `${s.vulnerable} with advisories`,
    `${s.flagged} with hijack signals`,
    ...(s.lockfileIssues > 0 ? [`${s.lockfileIssues} with lockfile problems`] : []),
    ...(s.allowed > 0 ? [`${s.allowed} allowed`] : []),
    `${s.failing} at --fail-on ${policy}`,
  ];
  return `${parts.join(', ')}: ${report.failed ? c.bold(c.red('FAIL')) : c.green('PASS')}`;
}

const CSV_HEADER = [
  'score',
  'failing',
  'package',
  'version',
  'dev',
  'malicious',
  'kev',
  'max_epss',
  'severity',
  'fix',
  'advisories',
  'reasons',
  'hijack_score',
  'signals',
  'introduced_by',
  'allowed',
];

/** One row per flagged package; advisory ids, reasons and signals are joined with "; ". */
export function renderCsv(report: Report): string {
  const rows = report.findings.map((f) => {
    const epss = Math.max(-1, ...f.advisories.map((a) => a.epss?.epss ?? -1));
    const severity = f.advisories.find((a) => a.severity)?.severity ?? '';
    return [
      f.score,
      f.failing,
      f.name,
      f.version,
      f.dev,
      f.malicious,
      f.kev,
      epss < 0 ? '' : epss,
      severity,
      f.fix ?? '',
      f.advisories.map((a) => a.id).join('; '),
      formatReasons(f.reasons),
      f.hijackScore,
      formatReasons(f.signals),
      (f.introducedBy ?? []).join('; '),
      allowedText(f).join('; '),
    ].map((v) => csvCell(String(v)));
  });
  return [CSV_HEADER, ...rows].map((r) => r.join(',')).join('\r\n') + '\r\n';
}

/** `allowed until 2027-03-01 (template() is not used): GHSA-..., fresh`, one text per reason. */
export function allowedText(f: Finding): string[] {
  const groups = new Map<string, Set<string>>();
  for (const { id, reason, expires } of f.allowed ?? []) {
    const why = `(${clean(reason, 120)})`;
    const key = `allowed until ${expires} ${why}`;
    groups.set(key, (groups.get(key) ?? new Set()).add(id));
  }
  return [...groups].map(([key, ids]) => `${key}: ${[...ids].map((id) => clean(id, 60)).join(', ')}`);
}

/** `published 3 h ago +20; new install script: ... +40`. */
export function formatReasons(reasons: readonly Reason[]): string {
  return reasons
    .map((r) => (r.points === 0 ? r.text : `${r.text} ${r.points > 0 ? '+' : ''}${r.points}`))
    .join('; ');
}

/**
 * Quote when needed. Package names and advisory text come from outside: control and bidi
 * characters are dropped, and a leading =, +, - or @ is prefixed with ' so a spreadsheet
 * does not run it as a formula.
 */
function csvCell(value: string): string {
  const text = clean(value);
  const safe = /^[=+\-@]/.test(text) ? `'${text}` : text;
  return /[",\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}
