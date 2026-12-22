import { isAbsolute, relative, resolve, sep } from 'node:path';

import { ACTION_LABELS, actionFor, planActions, type Action } from './actions.ts';
import { allowedText, badge, percent, ratingText, signalText, summaryLine } from './report.ts';
import type { Report } from './scan.ts';
import type { Finding } from './score.ts';
import { clean } from './text.ts';

/**
 * GitHub Actions output: annotations (workflow commands) that put findings on the
 * lockfile's lines in a pull request, and a Markdown step summary. Text from outside is
 * escaped for both: a newline in an annotation would start a workflow command of its
 * own, and Markdown in a summary could add links, images or HTML.
 */

/** GitHub shows at most 10 error and 10 warning annotations of a step. */
export const ANNOTATION_LIMIT = 10;
/** Rows in the summary's findings table; the rest are counted. */
const TABLE_LIMIT = 50;
/** Failing packages in the diagram, and packages drawn of one chain: more is unreadable. */
const DIAGRAM_LIMIT = 10;
const CHAIN_LIMIT = 8;

export interface Annotations {
  /** Workflow command lines, `::error ...` and `::warning ...`. */
  lines: string[];
  /** Findings that did not fit within ANNOTATION_LIMIT. */
  leftOut: number;
}

/**
 * One annotation per finding, on its lockfile line when known: `::error` for those that
 * meet --fail-on, `::warning` for the rest, most serious first. `workspace` is the
 * repository root (GITHUB_WORKSPACE), which annotation paths are relative to; a lockfile
 * outside it gets annotations without a file.
 */
export function annotations(report: Report, workspace: string, cwd: string): Annotations {
  const file = repoPath(report.lockfile, workspace, cwd);
  const errors = report.findings.filter((f) => f.failing);
  const warnings = report.findings.filter((f) => !f.failing);
  const lines = [
    ...errors.slice(0, ANNOTATION_LIMIT).map((f) => errorAnnotation(f, report, file)),
    ...warnings.slice(0, ANNOTATION_LIMIT).map((f) => warningAnnotation(f, file)),
  ];
  return { lines, leftOut: report.findings.length - lines.length };
}

/** The lockfile's path from the repository root, with `/`; undefined when it is outside. */
export function repoPath(lockfile: string, workspace: string, cwd: string): string | undefined {
  const rel = relative(workspace, resolve(cwd, lockfile));
  return rel === '' || rel.startsWith('..') || isAbsolute(rel) ? undefined : rel.split(sep).join('/');
}

function errorAnnotation(f: Finding, report: Report, file: string | undefined): string {
  const a = actionFor(f, report);
  const message = [...(a.via ? [`Via: ${a.via}`] : []), ...a.why, 'What to do:', ...a.steps.map((s, i) => `${i + 1}. ${s}`)].join('\n');
  return command('error', { file, line: f.line, title: `deepwatch: ${ACTION_LABELS[a.kind]} ${a.pkg}` }, message);
}

function warningAnnotation(f: Finding, file: string | undefined): string {
  const why = [...f.signals.map(signalText), ...f.advisories.map((a) => `${a.id}: ${ratingText(a)}`)].map((t) => clean(t));
  const fix = f.fix ? [`Fix: upgrade to ${clean(f.fix, 40)}.`] : [];
  const pkg = clean(`${f.name}@${f.version}${f.dev ? ' (dev)' : ''}`, 80);
  const title = `deepwatch: ${pkg}, ${badge(f)}`;
  return command('warning', { file, line: f.line, title }, [...why, ...allowedText(f), ...fix].join('\n'));
}

/** A workflow command with its properties and message escaped the way the runner reads them. */
export function command(
  kind: 'error' | 'warning',
  props: { file?: string | undefined; line?: number | undefined; title: string },
  message: string,
): string {
  const parts = [
    ...(props.file !== undefined ? [`file=${escapeProperty(props.file)}`] : []),
    ...(props.file !== undefined && props.line !== undefined ? [`line=${props.line}`] : []),
    `title=${escapeProperty(props.title)}`,
  ];
  return `::${kind} ${parts.join(',')}::${escapeData(message)}`;
}

/** `%`, CR and LF: with them escaped, a message cannot end its command line. */
export function escapeData(text: string): string {
  return text.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}

/** A property value also may not contain `:` or `,`, which end it. */
export function escapeProperty(text: string): string {
  return escapeData(text).replaceAll(':', '%3A').replaceAll(',', '%2C');
}

/**
 * The step summary: the verdict, what to do about each failing package, the findings
 * and the warnings. `leftOut` is the number of findings without an annotation.
 */
export function stepSummary(report: Report, leftOut = 0): string {
  const out = [
    `## deepwatch: ${report.failed ? 'FAIL' : 'PASS'}`,
    '',
    `${code(report.lockfile)}: ${md(summaryLine(report))}`,
  ];
  const actions = planActions(report);
  if (actions.length > 0) out.push('', '### Action required', ...actions.flatMap(actionMarkdown));
  out.push(...diagram(report));
  if (report.findings.length > 0) {
    out.push(
      '',
      '### Findings',
      '',
      '| | Package | CVSS | EPSS | KEV | Hijack score | Fix | Why |',
      '| --- | --- | ---: | ---: | --- | ---: | --- | --- |',
      ...report.findings.slice(0, TABLE_LIMIT).map((f) =>
        [
          f.failing ? '**!**' : '',
          `${code(`${f.name}@${f.version}`, true)}${f.dev ? ' (dev)' : ''}`,
          f.malicious || f.cvss === undefined ? '-' : f.cvss.toFixed(1),
          f.malicious || f.epss === undefined ? '-' : percent(f.epss),
          f.kev ? 'yes' : '-',
          f.hijackScore > 0 ? String(f.hijackScore) : '-',
          f.fix ? code(f.fix, true) : f.malicious ? 'remove' : '-',
          md([...f.signals.map(signalText), ...advisoryText(f), ...allowedText(f)].join('; ')),
        ].join(' | '),
      ).map((row) => `| ${row} |`),
    );
    const more = report.findings.length - TABLE_LIMIT;
    if (more > 0) out.push('', `_and ${more} more finding(s): see the JSON report_`);
  }
  if (report.warnings.length > 0) {
    out.push('', '### Warnings', '', ...report.warnings.map((w) => `- ${md(w)}`));
  }
  const notes = [
    `deepwatch ${md(report.version)}`,
    ...(leftOut > 0 ? [`${leftOut} finding(s) without an annotation: GitHub shows ${ANNOTATION_LIMIT} of each kind`] : []),
  ];
  out.push('', `_${notes.join('. ')}_`, '');
  return out.join('\n');
}

/**
 * How the failing packages get into the project, as a Mermaid flowchart, which GitHub
 * draws itself: the shortest chain to each. Empty when no chain is known.
 */
export function diagram(report: Report): string[] {
  const known = report.findings.filter((f) => f.failing && f.introducedPath && f.introducedPath.length > 0);
  if (known.length === 0) return [];
  const drawn = known.slice(0, DIAGRAM_LIMIT);
  const byId = new Map(report.findings.map((f) => [`${f.name}@${f.version}`, f]));
  const nodes = new Map<string, string>();
  const lines = new Set<string>();
  const failing: string[] = [];
  const node = (id: string): string => {
    const old = nodes.get(id);
    if (old !== undefined) return old;
    const n = `n${nodes.size}`;
    nodes.set(id, n);
    const f = byId.get(id);
    const label = [mermaid(clean(id, 60))];
    if (f?.failing) label.push([ACTION_LABELS[actionFor(f, report).kind], ...(f.malicious ? [] : [badge(f)])].join(', '));
    else if (f) label.push(badge(f));
    lines.add(`  ${n}["${label.join('<br/>')}"]`);
    if (f?.failing) failing.push(n);
    return n;
  };
  for (const f of drawn) {
    const chain = f.introducedPath as string[];
    const skipped = chain.length - CHAIN_LIMIT;
    const head = skipped > 0 ? chain.slice(0, CHAIN_LIMIT / 2) : chain;
    let from = 'project';
    for (const id of head) {
      const to = node(id);
      lines.add(`  ${from} --> ${to}`);
      from = to;
    }
    if (skipped <= 0) continue;
    let link = `-. "${skipped} more" .->`;
    for (const id of chain.slice(-CHAIN_LIMIT / 2)) {
      const to = node(id);
      lines.add(`  ${from} ${link} ${to}`);
      from = to;
      link = '-->';
    }
  }
  const more = known.length - drawn.length;
  return [
    '',
    '### How they get in',
    '',
    '```mermaid',
    'graph LR',
    '  project(["this project"])',
    ...lines,
    '  classDef failing fill:#cf222e,stroke:#82071e,color:#ffffff',
    `  class ${failing.join(',')} failing`,
    '```',
    '',
    `_The shortest way to each failing package; there can be others${more > 0 ? `. ${more} more not drawn` : ''}_`,
  ];
}

/**
 * Text from outside as a quoted Mermaid label: anything but plain name characters
 * becomes a character code, so it cannot end the label or the code block, or add HTML.
 */
function mermaid(text: string): string {
  return text.replace(/[^\w@/.+~ -]/gu, (c) => `#${c.codePointAt(0)};`);
}

function actionMarkdown(a: Action): string[] {
  return [
    '',
    `**${ACTION_LABELS[a.kind]}** ${code(a.pkg)} at ${code(a.at)}${a.via ? `, ${md(a.via)}` : ''}`,
    '',
    ...a.why.map((w) => `- ${md(w)}`),
    '',
    ...a.steps.map((s, i) => `${i + 1}. ${step(s)}`),
  ];
}

/** A step, with a trailing shell command shown as code. */
function step(text: string): string {
  const m = /^(.*?: )((?:git|npm|deepwatch) .+)$/.exec(text);
  return m ? `${md(m[1] as string)} ${code(m[2] as string)}` : md(text);
}

/** The most serious advisory of a finding, and how many more it has. */
function advisoryText(f: Finding): string[] {
  const [top] = f.advisories;
  if (!top) return [];
  const more = f.advisories.length - 1;
  return [`${top.id}${top.summary ? `: ${clean(top.summary, 80)}` : ''}${more > 0 ? ` and ${more} more` : ''}`];
}

/**
 * Text from outside as Markdown prose: characters that would make a link or an image
 * (`[`), HTML (`<`), an entity (`&`), emphasis, a code span or a table cell are
 * backslash-escaped, so the text shows as it is.
 */
export function md(text: string): string {
  return clean(text).replace(/[\\`*_[\]<>|~&]/g, '\\$&');
}

/**
 * Text from outside as a code span, which shows its content literally: the fence is
 * longer than any run of backticks inside. In a table cell `|` must be escaped too.
 */
export function code(text: string, inTable = false): string {
  const body = inTable ? clean(text).replaceAll('|', '\\|') : clean(text);
  const longest = Math.max(0, ...[...body.matchAll(/`+/g)].map((m) => m[0].length));
  const fence = '`'.repeat(longest + 1);
  const pad = body.startsWith('`') || body.endsWith('`') ? ' ' : '';
  return `${fence}${pad}${body}${pad}${fence}`;
}
