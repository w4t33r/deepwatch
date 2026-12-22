import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { RESULT_LIMIT, toSarif } from '../src/sarif.ts';
import type { Report } from '../src/scan.ts';
import type { FailOn, Finding, RatedAdvisory } from '../src/score.ts';
import type { Signal } from '../src/types.ts';

const adv = (id: string, over: Partial<RatedAdvisory> = {}): RatedAdvisory => ({
  id, cves: [], malicious: false, severity: 'HIGH', cvss: { score: 7.5, version: '3.1', vector: '' }, summary: 'Bad thing', ...over,
});
const sig = (code: Signal['code'], points: number, url?: string): Signal => ({ code, text: `${code} text`, points, ...(url && { url }) });
const finding = (over: Partial<Finding> = {}): Finding => {
  const signals = over.signals ?? [];
  const hijackScore = signals.reduce((sum, s) => sum + s.points, 0);
  return {
    name: 'lib', version: '1.0.0', dev: false, paths: ['node_modules/lib'], signals, hijackScore,
    malicious: false, kev: false, failing: hijackScore >= 50, advisories: [], line: 12, ...over,
  };
};
const report = (findings: Finding[], failOn: FailOn = 'suspect', lockfile = '/repo/app/package-lock.json'): Report => ({
  tool: 'deepwatch', version: '0.5.0', generatedAt: '', lockfile, failOn, failed: false,
  summary: { packages: 1, checked: 1, notChecked: 0, vulnerable: 0, flagged: 0, lockfileIssues: 0, contentChecked: 0, failing: 0, allowed: 0 },
  warnings: [], findings,
});
const run = (r: Report, workspace = '/repo') => {
  const [only] = toSarif(r, workspace, '/').sarif.runs;
  assert.ok(only);
  return only;
};
const ids = (r: Report) => run(r).results.map((x) => `${x.level} ${x.ruleId}`);

describe('toSarif', () => {
  it('gives one result per problem, on the lockfile line, with its rule', () => {
    const r = run(report([
      finding({ signals: [sig('fresh', 20), sig('new-install-script', 40)], advisories: [adv('GHSA-1', { fix: '1.0.2' })] }),
      finding({ name: 'other', advisories: [adv('GHSA-1')], line: 40 }),
    ]));
    assert.deepEqual(r.results.map((x) => `${x.level} ${x.ruleId}`), ['error fresh', 'error new-install-script', 'warning GHSA-1', 'warning GHSA-1']);
    assert.equal(r.tool.driver.rules.length, 3, 'a rule is there once');
    for (const x of r.results) assert.equal(r.tool.driver.rules[x.ruleIndex]?.id, x.ruleId);
    assert.deepEqual(r.results[3]?.locations, [
      { physicalLocation: { artifactLocation: { uri: 'app/package-lock.json' }, region: { startLine: 40, startColumn: 1, endLine: 40, endColumn: 2 } } },
    ]);
    assert.equal(r.results[2]?.message.text, 'lib@1.0.0: Bad thing (GHSA-1; CVSS 7.5 HIGH, no EPSS score). Upgrade to 1.0.2.');
    assert.equal(r.automationDetails.id, 'deepwatch/app/package-lock.json/');
    assert.equal(r.tool.driver.rules[2]?.properties['security-severity'], '7.5', 'the CVSS score');
    const kev = { cve: 'CVE-1', dateAdded: '2026-01-02', knownRansomware: false };
    const [rule] = run(report([finding({ kev: true, advisories: [adv('GHSA-2', { kev, cvss: undefined })] })])).tool.driver.rules;
    assert.deepEqual(rule?.properties, { tags: ['security', 'vulnerability', 'cisa-kev'], 'security-severity': '8.0' }, 'without a CVSS score, the level');
  });

  it('leaves weak registry signals out, but never strong ones or lockfile problems', () => {
    assert.deepEqual(ids(report([finding({ signals: [sig('fresh', 20)] })])), []);
    assert.deepEqual(ids(report([finding({ signals: [sig('lockfile-no-integrity', 20)] })])), ['warning lockfile-no-integrity']);
    const strong = finding({ signals: [sig('fresh', 20), sig('new-install-script', 40)] });
    assert.deepEqual(ids(report([strong], 'none')), ['warning fresh', 'warning new-install-script'], 'also when nothing can fail');
  });

  it('takes the level from --fail-on', () => {
    const malware = finding({ malicious: true, failing: true, advisories: [adv('MAL-1', { malicious: true }), adv('GHSA-1')] });
    assert.deepEqual(ids(report([malware])), ['error MAL-1', 'warning GHSA-1']);
    assert.deepEqual(ids(report([malware], 'cvss:7')), ['error MAL-1', 'error GHSA-1']);
  });

  it('leaves out what the allowlist accepts: GitHub ignores suppressions', () => {
    const allowed = [{ id: 'GHSA-1', reason: 'r', expires: '2027-01-01' }];
    assert.deepEqual(ids(report([finding({ advisories: [adv('GHSA-1'), adv('GHSA-2')], allowed })])), ['warning GHSA-2']);
  });

  it('keeps an alert across commits, but not for another version or URL', () => {
    const hash = (over: Partial<Finding>) => run(report([finding(over)])).results[0]?.partialFingerprints.primaryLocationLineHash;
    const swapped = (url: string) => ({ signals: [sig('lockfile-undeclared-url', 60, url)] });
    assert.equal(hash({ ...swapped('a.example/x'), line: 99 }), hash(swapped('a.example/x')), 'the line may move');
    assert.notEqual(hash(swapped('b.example/x')), hash(swapped('a.example/x')));
    assert.notEqual(hash({ ...swapped('a.example/x'), version: '1.0.1' }), hash(swapped('a.example/x')));
  });

  it('writes a file URI for a lockfile outside the repository, and escapes a path', () => {
    const uri = (r: Report) => /"uri":"([^"]*)"/.exec(JSON.stringify(run(r).results))?.[1];
    const lockfile = finding({ signals: [sig('lockfile-http', 30)] });
    assert.match(uri(report([lockfile], 'suspect', '/else/package-lock.json')) ?? '', /^file:\/\/\/.*else\/package-lock\.json$/);
    assert.equal(uri(report([lockfile], 'suspect', '/repo/my app#1/yarn.lock')), 'my%20app%231/yarn.lock');
  });

  it('shows text from outside as text', () => {
    const evil = finding({ name: 'x\u001b[2J', advisories: [adv('GHSA-1', { summary: '[click](https://evil.example) {0} <img src=x>\u202e' })] });
    const r = run(report([evil]));
    assert.equal(r.results[0]?.message.text, 'x \\[2J@1.0.0: \\[click\\](https://evil.example) (0) <img src=x> (GHSA-1; CVSS 7.5 HIGH, no EPSS score).');
    assert.match(r.tool.driver.rules[0]?.help.markdown ?? '', /^\\\[click\\\]\(https:\/\/evil\.example\) \{0\} \\<img src=x\\>/);
  });

  it('counts what does not fit', () => {
    const many = Array.from({ length: RESULT_LIMIT + 3 }, (_, i) => finding({ name: `p${i}`, advisories: [adv('GHSA-1')] }));
    const { sarif, leftOut } = toSarif(report(many), '/repo', '/');
    assert.equal(sarif.runs[0]?.results.length, RESULT_LIMIT);
    assert.equal(leftOut, 3);
  });
});
