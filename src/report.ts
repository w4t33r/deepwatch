import { ACTION_LABELS, actionKind, planActions, type Action, type ActionKind } from './actions.ts';
import { paint, type Paint } from './color.ts';
import type { Finding, Reason } from './score.ts';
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
 *
 * Below the table, when something fails, what to do about each failing package (the
 * last thing on screen after a run), then the summary line. With `color`, failing rows,
 * the action block and the verdict are colored.
 */
export function renderTable(report: Report, color = false): string {
  const c = paint(color);
  const lines: string[] = [];
  if (report.findings.length > 0) {
    const rows = report.findings.map((f) =>
      [
        f.failing ? '!' : ' ',
        String(f.score),
        `${f.name}@${f.version}${f.dev ? ' (dev)' : ''}`,
        f.fix ?? (f.malicious ? 'remove' : '-'),
        String(f.advisories.length),
        [formatReasons(f.signals), formatReasons(f.reasons), ...allowedText(f)].filter(Boolean).join(' | '),
      ].map((cell) => clean(cell) || ' '),
    );
    const head = [' ', 'SCORE', 'PACKAGE', 'FIX', 'ADV', 'WHY'];
    const width = (col: number) => Math.max(...[head, ...rows].map((r) => (r[col] ?? '').length));
    const right = new Set([1, 4]);
    // Pad first, then color: escape codes have no width on screen.
    const fmt = (r: string[], color?: (text: string) => string) =>
      r
        .map((cell, i) => {
          const padded = i === r.length - 1 ? cell : right.has(i) ? cell.padStart(width(i)) : cell.padEnd(width(i));
          return color && i <= 1 ? color(padded) : padded;
        })
        .join('  ');
    lines.push(
      fmt(head),
      ...report.findings.map((f, i) => fmt(rows[i] as string[], f.failing ? tint(actionKind(f), c) : undefined)),
      '',
    );
  }
  const actions = planActions(report);
  if (actions.length > 0) lines.push(...renderActions(actions, c), '');
  lines.push(summaryLine(report, color));
  return lines.join('\n') + '\n';
}

/**
 * The action block: per failing package, where it is, why it fails and what to do.
 *
 *   ACTION REQUIRED: 1 package(s)
 *
 *   MALWARE  flatmap-stream@0.1.1 (dev)
 *     at   node_modules/flatmap-stream
 *     why  GHSA-9x64-5r7x-2q53 (CRITICAL): Malicious code in flatmap-stream, https://osv.dev/...
 *     do   Do not install it. Remove it: upgrade or drop the package that depends on it.
 */
export function renderActions(actions: readonly Action[], c: Paint = paint(false)): string[] {
  const lines = [c.bold(`ACTION REQUIRED: ${actions.length} package(s)`)];
  const block = (label: string, items: readonly string[]) =>
    items.map((item, i) => `${i === 0 ? `  ${label.padEnd(5)}` : ' '.repeat(7)}${item}`);
  for (const a of actions) {
    lines.push(
      '',
      `${tint(a.kind, c)(c.bold(ACTION_LABELS[a.kind]))}  ${a.pkg}`,
      ...block('at', a.at === '-' ? [] : [a.at]),
      ...block('via', a.via ? [a.via] : []),
      ...block('why', a.why),
      ...block('do', a.steps),
    );
  }
  return lines;
}

/** Red for what is certain or exploited, yellow for what still needs a look. */
function tint(kind: ActionKind, c: Paint): (text: string) => string {
  return kind === 'hijack' || kind === 'advisory' ? c.yellow : c.red;
}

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
