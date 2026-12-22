import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { actionFor } from './actions.ts';
import { md, repoPath } from './github.ts';
import { ratingText } from './report.ts';
import type { Report } from './scan.ts';
import { isFailing, remaining, SUSPECT_THRESHOLD, type FailOn, type Finding, type RatedAdvisory } from './score.ts';
import { clean } from './text.ts';
import type { Signal, SignalCode } from './types.ts';

/**
 * SARIF 2.1.0 for GitHub code scanning (`--sarif <file>`), which shows one alert per
 * result and follows it across commits by its fingerprint. Only properties GitHub reads
 * are written: it ignores `suppressions`, so what the allowlist accepts is left out
 * instead of showing up as an open alert.
 *
 * A result is one problem of one package: an advisory, or a signal. Registry
 * signals that are weak even together (a fresh release, and nothing else) are left out:
 * they come and go with every release, and the JSON report has them. Lockfile problems
 * always count.
 */

/** GitHub shows 5,000 results of a run. */
export const RESULT_LIMIT = 5000;

/** What each signal means, and its `security-severity` (9+ critical, 7+ high, 4+ medium). */
const RULES: Record<SignalCode, { title: string; severity: number }> = {
  removed: { title: 'Version removed from the npm registry', severity: 9.5 },
  fresh: { title: 'Release younger than the cooldown', severity: 4 },
  'new-install-script': { title: 'New install script', severity: 7.5 },
  'provenance-dropped': { title: 'Provenance dropped', severity: 7 },
  'size-jump': { title: 'Package size jumped', severity: 5 },
  'new-dependency': { title: 'New dependency in a recent release', severity: 5 },
  'new-publisher': { title: 'First release by an npm account', severity: 5 },
  'provenance-source-changed': { title: 'Built from another repository or workflow', severity: 7.5 },
  'risky-install-script': { title: 'Risky install command', severity: 7.5 },
  'dormant-revived': { title: 'Release after a long silence', severity: 5 },
  'trusted-publisher-dropped': { title: 'Published by hand instead of by CI', severity: 7.5 },
  'bin-shadows-command': { title: 'Package replaces a system command in npm scripts', severity: 8.5 },
  'remote-dependency': { title: 'New dependency from outside the registry', severity: 8 },
  'new-package': { title: 'Package published for the first time days ago', severity: 4 },
  'publish-burst': { title: 'Several releases at once', severity: 4 },
  'manifest-mismatch': { title: 'Tarball differs from the registry metadata', severity: 8.5 },
  'install-capability-added': { title: 'Install-time code gained a capability', severity: 8 },
  'obfuscated-code': { title: 'New obfuscated code', severity: 7.5 },
  'risky-build-file': { title: 'Build file that runs a hidden command', severity: 8.5 },
  'runtime-capability-added': { title: 'Package code gained a capability malware uses', severity: 8 },
  'disguised-file': { title: 'File that is not what its name says', severity: 8 },
  'new-binary': { title: 'New executable file', severity: 6 },
  'content-integrity-mismatch': { title: 'Tarball does not match the lockfile integrity', severity: 9 },
  'public-name-clash': { title: 'Private package name is taken on npmjs', severity: 7 },
  typosquat: { title: 'Name looks like a popular package', severity: 7 },
  'lockfile-url-mismatch': { title: 'Lockfile URL is for another package', severity: 9 },
  'lockfile-foreign-host': { title: 'Lockfile URL on an unknown registry', severity: 9 },
  'lockfile-undeclared-url': { title: 'Lockfile source the project did not ask for', severity: 9 },
  'lockfile-name-mismatch': { title: 'Another package in place of a dependency', severity: 9 },
  'lockfile-http': { title: 'Lockfile URL uses plain http', severity: 6 },
  'lockfile-no-integrity': { title: 'No integrity hash in the lockfile', severity: 5 },
};

const ADVISORY_SEVERITY = { CRITICAL: 9.5, HIGH: 8, MODERATE: 5.5, LOW: 2 } as const;

interface Rule {
  id: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  helpUri?: string;
  help: { text: string; markdown: string };
  properties: { tags: string[]; 'security-severity': string };
}

export interface Sarif {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: { driver: { name: string; semanticVersion: string; informationUri: string; rules: Rule[] } };
    automationDetails: { id: string };
    results: Array<{
      ruleId: string;
      ruleIndex: number;
      level: 'error' | 'warning';
      message: { text: string };
      locations: unknown[];
      partialFingerprints: { primaryLocationLineHash: string };
    }>;
  }>;
}

/** The report as SARIF, and how many results did not fit. `workspace` and `cwd` as in `annotations`. */
export function toSarif(report: Report, workspace: string, cwd: string): { sarif: Sarif; leftOut: number } {
  const path = repoPath(report.lockfile, workspace, cwd);
  const uri = path === undefined ? pathToFileURL(resolve(cwd, report.lockfile)).href : encodeURI(path).replace(/[?#]/g, encodeURIComponent);
  const problems = report.findings.flatMap((f) => problemsOf(remaining(f), report.failOn));
  const kept = problems.slice(0, RESULT_LIMIT);

  const rules: Rule[] = [];
  const index = new Map<string, number>();
  const results = kept.map((p) => {
    let ruleIndex = index.get(p.rule.id);
    if (ruleIndex === undefined) {
      ruleIndex = rules.push(p.rule) - 1;
      index.set(p.rule.id, ruleIndex);
    }
    const f = p.finding;
    const startLine = f.line ?? 1;
    const action = actionFor(f, report);
    const text = [
      `${f.name}@${f.version}${f.dev ? ' (dev)' : ''}: ${p.text}.`,
      ...(action.via ? [`It ${action.via.startsWith('comes') ? '' : 'is '}${action.via}.`] : []),
      ...(p.level === 'error' ? action.steps : p.fix ? [`Upgrade to ${p.fix}.`] : []),
    ].join(' ');
    return {
      ruleId: p.rule.id,
      ruleIndex,
      level: p.level,
      message: { text: plain(text) },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine, startColumn: 1, endLine: startLine, endColumn: 2 },
          },
        },
      ],
      // The version and the URL are part of it: an alert someone dismissed must not hide the next one.
      partialFingerprints: { primaryLocationLineHash: fingerprint([uri, p.rule.id, f.name, f.version, p.url ?? '']) },
    };
  });
  const sarif: Sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'deepwatch',
            semanticVersion: report.version,
            informationUri: 'https://github.com/w4t33r/deepwatch-cli',
            rules,
          },
        },
        // The category: two lockfiles of one repository must not replace each other's alerts.
        automationDetails: { id: `deepwatch/${path ?? 'lockfile'}/` },
        results,
      },
    ],
  };
  return { sarif, leftOut: problems.length - kept.length };
}

interface Problem {
  finding: Finding;
  rule: Rule;
  level: 'error' | 'warning';
  text: string;
  url?: string;
  fix?: string;
}

function problemsOf(f: Finding, failOn: FailOn): Problem[] {
  const fails = (part: { hijackScore: number } | RatedAdvisory) =>
    'hijackScore' in part
      ? isFailing({ malicious: false, kev: false, hijackScore: part.hijackScore, advisories: [] }, failOn)
      : isFailing({ malicious: part.malicious, kev: part.kev !== undefined, hijackScore: 0, advisories: [part] }, failOn);
  const bySignals = fails({ hijackScore: f.hijackScore });
  // Strong signals count under any policy: `--fail-on none` is a way to only report.
  const strong = bySignals || f.hijackScore >= SUSPECT_THRESHOLD;
  const signals = f.signals.filter((s) => strong || s.code.startsWith('lockfile-'));
  return [
    ...signals.map((s): Problem => ({
      finding: f,
      rule: signalRule(s),
      level: bySignals ? 'error' : 'warning',
      text: s.text,
      ...(s.url !== undefined && { url: s.url }),
    })),
    ...f.advisories.map((a): Problem => ({
      finding: f,
      rule: advisoryRule(a),
      level: fails(a) ? 'error' : 'warning',
      text: `${a.summary ?? 'known vulnerability'} (${a.id}; ${ratingText(a)})`,
      ...(a.fix !== undefined && { fix: a.fix }),
    })),
  ];
}

function signalRule(s: Signal): Rule {
  const { title, severity } = RULES[s.code];
  const anchor = s.code.startsWith('lockfile-') ? 'lockfile-checks' : 'hijack-signals';
  const helpUri = `https://github.com/w4t33r/deepwatch-cli#${anchor}`;
  const text = `${title}. deepwatch reports it before the package is installed.`;
  return rule(s.code, title, severity, helpUri, text, ['security', 'supply-chain']);
}

function advisoryRule(a: RatedAdvisory): Rule {
  const severity = a.malicious ? 10 : a.cvss?.score ?? (a.severity ? ADVISORY_SEVERITY[a.severity] : 5);
  const title = clean(a.summary ?? a.id, 200) || a.id;
  const cves = a.cves.length > 0 ? ` (${a.cves.join(', ')})` : '';
  const helpUri = `https://osv.dev/vulnerability/${encodeURIComponent(a.id)}`;
  return rule(a.id, title, severity, helpUri, `${title}${cves}.`, ['security', a.malicious ? 'malware' : 'vulnerability', ...(a.kev ? ['cisa-kev'] : [])]);
}

function rule(id: string, title: string, severity: number, helpUri: string, text: string, tags: string[]): Rule {
  return {
    id: clean(id, 100),
    shortDescription: { text: plain(title) },
    fullDescription: { text: plain(text) },
    helpUri,
    help: { text: `${plain(text)} ${helpUri}`, markdown: `${md(text)}\n\n[Details](${helpUri})` },
    properties: { tags, 'security-severity': severity.toFixed(1) },
  };
}

/** Text from outside in a SARIF message, where `[a](b)` is a link and `{0}` a placeholder. */
function plain(text: string): string {
  return clean(text, 1000).replace(/[\\[\]]/g, '\\$&').replaceAll('{', '(').replaceAll('}', ')');
}

function fingerprint(parts: readonly string[]): string {
  return `${createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 16)}:1`;
}
