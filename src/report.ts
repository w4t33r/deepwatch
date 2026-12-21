import type { Reason } from './score.ts';
import type { Report } from './scan.ts';
import { clean } from './text.ts';

/**
 * Terminal table, one row per flagged package, highest score first. Rows that meet
 * --fail-on start with "!". WHY lists hijack signals first, then the reasons of the top
 * advisory, separated by " | ". Names, versions and reasons come from the lockfile, the
 * registry and advisories, so every cell is made safe to print.
 *
 *     SCORE  PACKAGE               FIX      ADV  WHY
 *   !   100  flatmap-stream@0.1.1  remove     3  malware (MAL-2025-20690)
 *   !    60  some-lib@2.0.1        -          0  published 3 h ago +20; new install script: ...
 *        21  lodash@4.17.20        4.17.21    4  EPSS 0.21 (top 2.4%) +6; HIGH +15
 */
export function renderTable(report: Report): string {
  const lines: string[] = [];
  if (report.findings.length > 0) {
    const rows = report.findings.map((f) =>
      [
        f.failing ? '!' : ' ',
        String(f.score),
        `${f.name}@${f.version}${f.dev ? ' (dev)' : ''}`,
        f.fix ?? (f.malicious ? 'remove' : '-'),
        String(f.advisories.length),
        [formatReasons(f.signals), formatReasons(f.reasons)].filter(Boolean).join(' | '),
      ].map((cell) => clean(cell) || ' '),
    );
    const head = [' ', 'SCORE', 'PACKAGE', 'FIX', 'ADV', 'WHY'];
    const width = (col: number) => Math.max(...[head, ...rows].map((r) => (r[col] ?? '').length));
    const right = new Set([1, 4]);
    const fmt = (r: string[]) =>
      r
        .map((cell, i) =>
          i === r.length - 1 ? cell : right.has(i) ? cell.padStart(width(i)) : cell.padEnd(width(i)),
        )
        .join('  ');
    lines.push(fmt(head), ...rows.map(fmt), '');
  }
  lines.push(summaryLine(report));
  return lines.join('\n') + '\n';
}

export function summaryLine(report: Report): string {
  const s = report.summary;
  const policy = typeof report.failOn === 'number' ? `score >= ${report.failOn}` : report.failOn;
  const parts = [
    `${s.checked} package(s) checked`,
    ...(s.notChecked > 0 ? [`${s.notChecked} not checked`] : []),
    `${s.vulnerable} with advisories`,
    `${s.flagged} with hijack signals`,
    ...(s.lockfileIssues > 0 ? [`${s.lockfileIssues} with lockfile problems`] : []),
    `${s.failing} at --fail-on ${policy}`,
  ];
  return `${parts.join(', ')}: ${report.failed ? 'FAIL' : 'PASS'}`;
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
    ].map((v) => csvCell(String(v)));
  });
  return [CSV_HEADER, ...rows].map((r) => r.join(',')).join('\r\n') + '\r\n';
}

function formatReasons(reasons: readonly Reason[]): string {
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
