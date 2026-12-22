import { basename, isAbsolute, relative } from 'node:path';

import { ACTION_LABELS, ACTION_MEANING, planActions, type Action, type ActionKind } from './actions.ts';
import { paint, type Paint } from './color.ts';
import { allowedText, cvssText, formatSignals, percent, ratingText } from './report.ts';
import type { Report } from './scan.ts';
import { limitOf, remaining, SUSPECT_THRESHOLD, type FailOn, type Finding } from './score.ts';
import { clean } from './text.ts';

/**
 * What a person reads after a scan. A terminal leaves the end of the output on screen, so
 * the most important part comes last:
 *
 *   1. what was checked, and where something turned up;
 *   2. findings that do not block, one row each;
 *   3. findings that block, grouped by kind, with the advice they share given once;
 *   4. the verdict, and the rule it follows.
 *
 * Every status has a word next to its symbol, so nothing is lost without color.
 */
export interface Style {
  color?: boolean;
  /** Columns of the terminal; undefined when it is not one. */
  width?: number;
  /** Every row, and every advisory and signal behind it. */
  verbose?: boolean;
}

const MAX_WIDTH = 100;
const MIN_WIDTH = 60;
/** Rows of findings that do not block, without --verbose. */
export const ROW_LIMIT = 15;
/** Names longer than this do not push the column next to them to the right. */
const NAME_WIDTH = 40;

const SEVERITIES = ['CRITICAL', 'HIGH', 'MODERATE', 'LOW'] as const;

export function renderReport(report: Report, style: Style = {}): string {
  const c = paint(style.color ?? false);
  const width = widthOf(style);
  const verbose = style.verbose ?? false;
  const lockfile = shownPath(report.lockfile);
  const blocks = [
    [`${c.bold(`deepwatch ${report.version}`)}  ${lockfile}`],
    checks(report, c),
    others(report, c, width, verbose),
    ...blocking(report, c, width, verbose),
    verdict(report, c, width),
  ];
  return `${blocks.filter((b) => b.length > 0).map((b) => b.join('\n')).join('\n\n')}\n`;
}

type Mark = 'ok' | 'look' | 'blocks';

/** One line per check: how far it got, and whether something it found blocks. */
function checks(report: Report, c: Paint): string[] {
  const s = report.summary;
  const failing = report.findings.filter((f) => f.failing).map((f) => remaining(f));
  const kinds = new Set(planActions(report).map((a) => a.kind));
  const malware = report.findings.filter((f) => f.malicious).length;
  const kev = report.findings.filter((f) => f.kev).length;
  const mark = (found: number, blocks: boolean): Mark => (blocks ? 'blocks' : found > 0 ? 'look' : 'ok');
  const line = (m: Mark, label: string, text: string) => {
    const symbol = m === 'ok' ? c.green('✔') : m === 'look' ? c.yellow('!') : c.red('✖');
    return `  ${symbol} ${label.padEnd(12)}${text}`;
  };
  const known = [
    ...(malware > 0 ? [`${malware} with malware`] : []),
    ...(kev > 0 ? [`${kev} exploited in the wild`] : []),
  ];
  const removed = report.findings.filter((f) => f.signals.some((x) => x.code === 'removed')).length;
  const taken = planActions(report).filter((a) => a.kind === 'hijack').length;
  const unusual = [
    ...(removed > 0 ? [`${removed} removed by npm`] : []),
    ...(taken > 0 ? [`${taken} likely taken over`] : []),
  ];
  return [
    line(
      mark(s.lockfileIssues, kinds.has('tampered')),
      'Lockfile',
      s.lockfileIssues > 0
        ? `${count(s.lockfileIssues, 'package')} with a wrong or unverifiable source`
        : `${count(s.packages, 'package')}, no sign of tampering`,
    ),
    line(
      mark(s.vulnerable, failing.some((f) => f.malicious) || kinds.has('kev') || kinds.has('advisory')),
      'Advisories',
      s.vulnerable > 0
        ? `${count(s.vulnerable, 'package')} with known problems${known.length > 0 ? `: ${known.join(', ')}` : ''}`
        : 'none known for these versions',
    ),
    line(
      mark(s.flagged, taken > 0 || failing.some((f) => f.signals.some((x) => x.code === 'removed'))),
      'Registry',
      s.flagged > 0
        ? `${count(s.flagged, 'package')} with something unusual${unusual.length > 0 ? `: ${unusual.join(', ')}` : ''}`
        : 'nothing unusual about these releases',
    ),
    ...(s.contentChecked > 0 ? [`    ${'Contents'.padEnd(12)}${count(s.contentChecked, 'suspicious tarball')} read`] : []),
    ...(s.notChecked > 0
      ? [line('look', 'Not checked', `${count(s.notChecked, 'package')} from git, files or URLs (see the warning)`)]
      : []),
  ];
}

/** Findings that do not block. What the allowlist accepts comes first: a row limit must not hide it. */
function others(report: Report, c: Paint, width: number, verbose: boolean): string[] {
  const all = report.findings.filter((f) => !f.failing);
  if (all.length === 0) return [];
  const accepted = all.filter((f) => (f.allowed ?? []).length > 0);
  const sorted = [...accepted, ...all.filter((f) => !accepted.includes(f))];
  const shown = verbose ? sorted : sorted.slice(0, Math.max(ROW_LIMIT, accepted.length));
  const names = shown.map((f) => nameOf(f));
  const pad = Math.min(NAME_WIDTH, Math.max(...names.map((n) => n.length)));
  const lines = [`${c.bold('Does not block')}  ${count(all.length, 'package')}${all.length > 1 ? ', most serious first' : ''}`];
  shown.forEach((f, i) => {
    const name = names[i] as string;
    const text = [problem(f), ...allowedText(f), ...(verbose ? details(f) : [])];
    const prefix = `  ${name.padEnd(pad)}  `;
    const indent = ' '.repeat(2 + pad + 2);
    const [first = '', ...rest] = text.flatMap((t) => wrap(clean(t), width - indent.length));
    lines.push(`${prefix}${first}`, ...rest.map((t) => `${indent}${t}`));
  });
  const left = all.length - shown.length;
  if (left > 0) lines.push(c.dim(`  and ${left} less serious: --verbose shows them all`));
  return lines;
}

/** `4 vulnerabilities, up to CVSS 8.1 HIGH and EPSS 2.3%, fixed in 4.18.0`. */
function problem(f: Finding): string {
  const parts = f.signals.length > 0 ? [`${f.signals.map((s) => s.text).join('; ')} (hijack score ${f.hijackScore})`] : [];
  const n = f.advisories.length;
  if (n > 0) {
    const worst = SEVERITIES.find((s) => f.advisories.some((a) => a.severity === s));
    const cvss = f.cvss !== undefined ? cvssText(f.cvss) : worst ? `${worst} (no CVSS score)` : 'no CVSS score';
    const epss = f.epss !== undefined ? `EPSS ${percent(f.epss)}` : 'no EPSS score';
    const known = f.malicious ? 'malware' : n === 1 ? `vulnerability, ${cvss}, ${epss}` : `${n} vulnerabilities, up to ${cvss} and ${epss}`;
    parts.push(
      [
        known,
        ...(f.kev ? ['exploited in the wild'] : []),
        f.fix ? `fixed in ${f.fix}` : 'no single version fixes it',
      ].join(', '),
    );
  }
  return parts.join('; ');
}

/** The parts of a hijack score, and the rating of each advisory, for --verbose. */
function details(f: Finding): string[] {
  return [
    ...(f.signals.length > 0 ? [`hijack score ${f.hijackScore}: ${formatSignals(f.signals)}`] : []),
    ...f.advisories.map((a) => `${a.id}: ${ratingText(a)}${a.fix ? `, fixed in ${a.fix}` : ''}`),
  ];
}

/** One block per kind of problem, the most serious one last: next to the verdict. */
function blocking(report: Report, c: Paint, width: number, verbose: boolean): string[][] {
  const groups = new Map<ActionKind, Action[]>();
  for (const a of planActions(report)) groups.set(a.kind, [...(groups.get(a.kind) ?? []), a]);
  return [...groups].reverse().map(([kind, actions]) => {
    const color = kind === 'hijack' || kind === 'advisory' ? c.yellow : c.red;
    // What holds for each package of the group is said once, below them.
    const shared = actions.length > 1 ? (actions[0] as Action).steps.filter((s) => actions.every((a) => a.steps.includes(s))) : [];
    return [
      `${color(c.bold(`✖ ${ACTION_LABELS[kind]}`))}  ${count(actions.length, 'package')}: ${ACTION_MEANING[kind]}`,
      ...actions.flatMap((a) => ['', ...renderAction(a, { c, width, verbose, shared, lockfile: report.lockfile })]),
      ...(shared.length > 0
        ? ['', `  ${c.bold(`For all ${actions.length}`)}`, ...shared.flatMap((s) => hang('    ', s, width))]
        : []),
    ];
  });
}

interface ActionStyle {
  c: Paint;
  width: number;
  verbose?: boolean;
  /** Steps shown elsewhere. */
  shared?: readonly string[];
  /** To point at the line of the entry; undefined when there is no lockfile. */
  lockfile?: string;
}

/**
 * One blocking package: what it is, where it comes from, why it blocks and what to do.
 *
 *   plain-crypto-js@4.2.1  hijack score 60
 *     where  package-lock.json:21, comes in through axios@1.14.1
 *     why    published 3 h ago +20
 *            new install script: postinstall "node setup.js" +40
 *     do     Hold it back: pin 4.2.0 until it is checked.
 *            See what changed:
 *              npm diff --diff=plain-crypto-js@4.2.0 --diff=plain-crypto-js@4.2.1
 */
export function renderAction(a: Action, style: ActionStyle): string[] {
  const { c, width } = style;
  const f = a.finding;
  const at = style.lockfile !== undefined && f.line !== undefined ? `${linePath(style.lockfile)}:${f.line}` : a.at;
  const where = [...(at === '-' ? [] : [at]), ...(a.via ? [a.via] : [])].join(', ');
  // Signals add up to the hijack score, so show each part.
  const bySignals = a.kind === 'hijack' || a.kind === 'tampered';
  const added = new Map(
    bySignals ? f.signals.map((s) => [clean(s.text), s.points] as const) : [],
  );
  const why = a.why.map((w) => (added.has(w) ? `${w} +${added.get(w)}` : w));
  const steps = a.steps.filter((s) => !style.shared?.includes(s));
  const block = (label: string, items: readonly string[]) =>
    items.flatMap((item, i) => {
      const lines = hang(' '.repeat(11), item, width, a.commands);
      if (i === 0) lines[0] = `    ${c.dim(label.padEnd(7))}${(lines[0] as string).slice(11)}`;
      return lines;
    });
  return [
    `  ${c.bold(a.pkg)}${bySignals ? `  hijack score ${f.hijackScore}` : ''}`,
    ...block('where', where ? [where] : []),
    ...block('why', why),
    ...block('all', style.verbose ? details(f).map((d) => clean(d)) : []),
    ...block('note', allowedText(f)),
    ...block('do', steps),
  ];
}

const POLICIES: Record<'malware' | 'kev' | 'suspect' | 'none', string> = {
  malware: 'blocks malware only',
  kev: 'blocks malware and exploited vulnerabilities',
  suspect: `blocks malware, exploited vulnerabilities and likely takeovers (${SUSPECT_THRESHOLD}+)`,
  none: 'never blocks',
};

function policyText(failOn: FailOn): string {
  const limit = limitOf(failOn);
  if (!limit) return POLICIES[failOn as keyof typeof POLICIES];
  const what = limit.metric === 'cvss' ? `CVSS ${limit.min} or more` : `an EPSS probability of ${percent(limit.min)} or more`;
  return `${POLICIES.suspect}, and vulnerabilities with ${what}`;
}

/** The last lines: the verdict in one sentence, and the rule it follows. */
function verdict(report: Report, c: Paint, width: number): string[] {
  const s = report.summary;
  const others = report.findings.length - s.failing;
  const extra = [
    ...(s.allowed > 0 ? [`${s.allowed} accepted by the allowlist`] : []),
    ...(s.notChecked > 0 ? [`${s.notChecked} not checked`] : []),
  ];
  const text = report.failed
    ? `${s.failing} of ${count(s.packages, 'package')} ${s.failing === 1 ? 'blocks' : 'block'} this install`
    : `nothing blocks this install (${count(s.packages, 'package')}${others > 0 ? `, ${others} worth a look` : ''})`;
  return verdictLines(report, text, c, width, extra);
}

/** `✖ FAIL  <text>`, and the policy in words below it. */
export function verdictLines(
  of: { failed: boolean; failOn: FailOn },
  text: string,
  c: Paint,
  width: number,
  extra: readonly string[] = [],
): string[] {
  const word = of.failed ? c.red(c.bold('✖ FAIL')) : c.green(c.bold('✔ PASS'));
  return [
    `${word}  ${c.bold(text)}${extra.length > 0 ? `; ${extra.join(', ')}` : ''}`,
    ...hang('        ', `--fail-on ${of.failOn} ${policyText(of.failOn)}`, width).map((l) => c.dim(l)),
  ];
}

/** Shows what a scan is doing on one line, which the next call replaces and `undefined` clears. */
export function progressLine(write: (text: string) => void, columns: () => number): (text: string | undefined) => void {
  let shown = false;
  return (text) => {
    if (text === undefined && !shown) return;
    shown = text !== undefined;
    // A line that wraps could not be cleared.
    write(`\r\u001b[2K${text === undefined ? '' : clean(text, Math.max(10, columns() - 1))}`);
  };
}

export function widthOf(style: Style): number {
  return Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, style.width ?? MAX_WIDTH));
}

/** `text` in lines of at most `width`. A command at its end gets its own line, never broken: it is there to be copied. */
function hang(indent: string, text: string, width: number, commands: readonly string[] = []): string[] {
  const command = commands.find((cmd) => text.endsWith(`: ${cmd}`));
  const prose = command === undefined ? text : text.slice(0, -command.length - 1);
  return [
    ...wrap(prose, width - indent.length).map((l) => `${indent}${l}`),
    ...(command === undefined ? [] : [`${indent}  ${command}`]),
  ];
}

/** Break at spaces. A longer word (a URL) keeps its line to itself, whole. */
function wrap(text: string, width: number): string[] {
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(' ')) {
    if (line !== '' && line.length + 1 + word.length > width) {
      lines.push(line);
      line = word;
    } else line = line === '' ? word : `${line} ${word}`;
  }
  lines.push(line);
  return lines;
}

function nameOf(f: Finding): string {
  return clean(`${f.name}@${f.version}${f.dev ? ' (dev)' : ''}`);
}

/** Relative when it is below the current folder: shorter, and terminals open `file:line`. */
function shownPath(path: string): string {
  const rel = relative(process.cwd(), path);
  return clean(rel === '' || rel.startsWith('..') || isAbsolute(rel) ? path : rel);
}

/** For a line that has more to say: outside the current folder only the name, the header has the path. */
function linePath(path: string): string {
  const shown = shownPath(path);
  return isAbsolute(shown) ? basename(shown) : shown;
}

function count(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}
