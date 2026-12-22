import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { planActions } from '../src/actions.ts';
import { applyAllowlist, parseAllowlist, type AllowEntry } from '../src/allowlist.ts';
import { InputError } from '../src/errors.ts';
import { renderCsv, summaryLine } from '../src/report.ts';
import { renderReport } from '../src/terminal.ts';
import type { Report } from '../src/scan.ts';
import type { Finding, RatedAdvisory } from '../src/score.ts';
import type { Signal } from '../src/types.ts';

const NOW = new Date('2026-12-20T12:00:00Z');
const adv = (id: string, over: Partial<RatedAdvisory> = {}): RatedAdvisory => ({
  id,
  cves: [],
  malicious: false,
  ...over,
});
const kev = { kev: { dateAdded: '2026-01-01', knownRansomware: false } } as Partial<RatedAdvisory>;
const sig = (code: Signal['code'], points: number, url?: string): Signal => ({ code, text: code, points, ...(url && { url }) });

function finding(advisories: RatedAdvisory[], signals: Signal[] = []): Finding {
  const hijackScore = signals.reduce((sum, s) => sum + s.points, 0);
  return {
    name: 'lib',
    version: '1.0.0',
    dev: false,
    paths: ['node_modules/lib'],
    signals,
    hijackScore,
    malicious: advisories.some((a) => a.malicious),
    kev: advisories.some((a) => a.kev !== undefined),
    failing: true,
    advisories,
  };
}
const entry = (ids: string[], over: Partial<AllowEntry> = {}): AllowEntry => ({
  package: 'lib@1.0.0',
  ids,
  reason: 'not reachable',
  expires: '2027-01-31',
  ...over,
});
const report = (f: Finding): Report => ({
  tool: 'deepwatch',
  version: '0',
  generatedAt: '',
  lockfile: 'package-lock.json',
  failOn: 'suspect',
  failed: f.failing,
  summary: { packages: 1, checked: 1, notChecked: 0, vulnerable: 1, flagged: 0, lockfileIssues: 0, contentChecked: 0, failing: f.failing ? 1 : 0, allowed: f.failing ? 0 : 1 },
  warnings: [],
  findings: [f],
});

describe('parseAllowlist', () => {
  const parse = (value: unknown) => parseAllowlist(JSON.stringify(value), 'allow.json');

  it('reads entries', () => {
    const e = entry(['GHSA-1', 'fresh'], { package: '@s/n@1.0.0-rc.1', url: 'cdn.example/x.tgz' });
    assert.deepEqual(parse({ allow: [e] }), [e]);
    assert.deepEqual(parse({ allow: [] }), []);
  });

  it('refuses anything that could allow more or less than was meant', () => {
    assert.throws(() => parseAllowlist('{', 'allow.json'), InputError);
    for (const doc of [[], {}, { allow: {} }, { allow: [], extra: 1 }]) assert.throws(() => parse(doc), InputError, JSON.stringify(doc));
    const bad: Array<[object, RegExp]> = [
      [{ package: 'lib' }, /exact version/],
      [{ package: 'lib@^1.0.0' }, /exact version/],
      [{ package: 'lib@latest' }, /exact version/],
      [{ package: 'lib@*' }, /exact version/],
      [{ ids: [] }, /"ids"/],
      [{ ids: 'GHSA-1' }, /"ids"/],
      [{ ids: [''] }, /"ids"/],
      [{ reason: ' ' }, /"reason"/],
      [{ expires: undefined }, /"expires"/],
      [{ expires: '2027-02-30' }, /"expires"/],
      [{ expires: 'never' }, /"expires"/],
      [{ url: 1 }, /"url"/],
      [{ expire: '2027-01-01' }, /unknown key "expire"/],
    ];
    for (const [over, message] of bad) {
      assert.throws(() => parse({ allow: [entry(['GHSA-1']), { ...entry(['GHSA-1']), ...over }] }), (err: Error) =>
        err instanceof InputError && message.test(err.message) && err.message.startsWith('allow.json: allow[1]: '), JSON.stringify(over));
    }
  });
});

describe('applyAllowlist', () => {
  it('takes an advisory out of the verdict, by its id or its CVE, and keeps it in the report', () => {
    for (const id of ['GHSA-1', 'CVE-2026-1']) {
      const f = finding([adv('GHSA-1', { ...kev, cves: ['CVE-2026-1'] })]);
      assert.deepEqual(applyAllowlist([f], [entry([id])], 'suspect', NOW), []);
      assert.equal(f.failing, false);
      assert.equal(f.advisories.length, 1);
      assert.deepEqual(f.allowed, [{ id: 'GHSA-1', reason: 'not reachable', expires: '2027-01-31' }]);
      const text = renderReport(report(f));
      assert.match(text, /\n  lib@1\.0\.0  vulnerability, [^]*\n +allowed until 2027-01-31 \(not reachable\): GHSA-1\n/);
      assert.match(text, /✔ PASS  nothing blocks this install \(.*\); 1 accepted by the allowlist\n/);
      assert.match(summaryLine(report(f)), /, 1 allowed, 0 at --fail-on suspect: PASS$/);
      assert.match(renderCsv(report(f)), /allowed until 2027-01-31 \(not reachable\): GHSA-1/);
    }
  });

  it('still fails on what is not listed, and advises only about that', () => {
    const f = finding([adv('GHSA-1', kev), adv('GHSA-2', { ...kev, fix: '1.0.2' })]);
    applyAllowlist([f], [entry(['GHSA-1'])], 'suspect', NOW);
    assert.equal(f.failing, true);
    const [action] = planActions(report(f));
    assert.equal(action?.why.length, 1);
    assert.match(action?.why[0] ?? '', /GHSA-2/);
    applyAllowlist([f], [entry(['GHSA-2'])], 'suspect', NOW);
    assert.equal(f.failing, false, 'two entries add up');
  });

  it('judges the points that are left, and the advisories for a cvss policy', () => {
    const signals = () => [sig('fresh', 20), sig('new-install-script', 40)];
    const f = finding([], signals());
    applyAllowlist([f], [entry(['new-install-script'])], 'suspect', NOW);
    assert.equal(f.failing, false);
    const cvss = (score: number) => ({ cvss: { score, version: '3.1' as const, vector: '' } });
    const g = finding([adv('GHSA-1', cvss(9.8)), adv('GHSA-2', cvss(5))]);
    applyAllowlist([g], [entry(['GHSA-1'])], 'cvss:7', NOW);
    assert.equal(g.failing, false);
    applyAllowlist([g], [entry(['GHSA-1'])], 'cvss:5', NOW);
    assert.equal(g.failing, true);
  });

  it('holds through its last day, and not after', () => {
    const last = finding([adv('GHSA-1', kev)]);
    applyAllowlist([last], [entry(['GHSA-1'], { expires: '2026-12-20' })], 'suspect', NOW);
    assert.equal(last.failing, false);
    const late = finding([adv('GHSA-1', kev)]);
    const warnings = applyAllowlist([late], [entry(['GHSA-1'], { expires: '2026-12-19' })], 'suspect', NOW);
    assert.equal(late.failing, true);
    assert.equal(late.allowed, undefined);
    assert.deepEqual(warnings, ['allowlist: lib@1.0.0: expired on 2026-12-19, no longer applied']);
  });

  it('never allows malware or a version npm removed', () => {
    const f = finding([adv('MAL-1', { malicious: true, cves: ['CVE-2026-9'] })], [sig('removed', 60)]);
    const warnings = applyAllowlist([f], [entry(['MAL-1', 'CVE-2026-9', 'removed'])], 'suspect', NOW);
    assert.equal(f.failing, true);
    assert.equal(f.allowed, undefined);
    assert.equal(warnings.filter((w) => w.includes('cannot be allowed')).length, 3);
  });

  it('allows a lockfile URL only as that URL', () => {
    const swapped = () => finding([], [sig('lockfile-undeclared-url', 60, 'git@github.com/evil/lib.git')]);
    for (const url of [undefined, 'git@github.com/acme/lib.git']) {
      const f = swapped();
      const [warning] = applyAllowlist([f], [entry(['lockfile-undeclared-url'], url ? { url } : {})], 'suspect', NOW);
      assert.equal(f.failing, true);
      assert.match(warning ?? '', /is about git@github\.com\/evil\/lib\.git: to allow it, set "url"/);
    }
    const f = swapped();
    assert.deepEqual(applyAllowlist([f], [entry(['lockfile-undeclared-url'], { url: 'git@github.com/evil/lib.git' })], 'suspect', NOW), []);
    assert.equal(f.failing, false);
  });

  it('says when an entry matches nothing: another version, or no longer reported', () => {
    const f = finding([adv('GHSA-1', kev)]);
    assert.deepEqual(applyAllowlist([f], [entry(['GHSA-1'], { package: 'lib@1.0.1' }), entry(['GHSA-9'])], 'suspect', NOW), [
      'allowlist: lib@1.0.1: GHSA-1 matches nothing now: remove it from the allowlist',
      'allowlist: lib@1.0.0: GHSA-9 matches nothing now: remove it from the allowlist',
    ]);
    assert.equal(f.failing, true);
  });
});
