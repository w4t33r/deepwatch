import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { Advisory } from '../src/advisories/types.ts';
import { InputError } from '../src/errors.ts';
import type { Intel } from '../src/intel/cache.ts';
import { buildFindings, isFailing, parseFailOn, rateAdvisory, unjudged } from '../src/score.ts';
import type { LockedPackage, Signal } from '../src/types.ts';

const adv = (over: Partial<Advisory> & { id: string }): Advisory => ({
  aliases: [],
  cves: [],
  cvss: [],
  cwes: [],
  malicious: false,
  npm: [],
  ...over,
});

const intel: Intel = {
  kev: {
    version: 't',
    released: 't',
    entries: new Map([
      ['CVE-1-KEV', { cve: 'CVE-1-KEV', dateAdded: '2021-12-10', knownRansomware: true }],
    ]),
  },
  epss: {
    scoreDate: '2026-12-20',
    rows: 3,
    scores: new Map([
      ['CVE-1-KEV', { epss: 0.9, percentile: 0.999 }],
      ['CVE-2-EPSS', { epss: 0.2, percentile: 0.97 }],
      ['CVE-3-LOW', { epss: 0.01, percentile: 0.5 }],
    ]),
  },
  epssPast: {
    scoreDate: '2026-11-20',
    rows: 2,
    scores: new Map([
      ['CVE-2-EPSS', { epss: 0.1, percentile: 0.9 }],
      ['CVE-1-KEV', { epss: 0.9, percentile: 0.999 }],
    ]),
  },
  fetchedAt: { kev: 't', epss: 't' },
  downloaded: { kev: false, epss: false },
  warnings: [],
};

const prod = { name: 'pkg', version: '1.0.0', dev: false };
const V31 = (rest: string) => `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/${rest}`;

describe('rateAdvisory', () => {
  it('keeps CVSS, EPSS with its trend, and KEV apart', () => {
    const kev = rateAdvisory(adv({ id: 'A', cves: ['CVE-1-KEV'], severity: 'CRITICAL', cvss: [V31('S:C/C:H/I:H/A:H')] }), prod, intel);
    assert.equal(kev.cvss?.score, 10);
    assert.equal(kev.epss?.epss, 0.9);
    assert.equal(kev.kev?.dateAdded, '2021-12-10');
    assert.equal(rateAdvisory(adv({ id: 'A', cves: ['CVE-2-EPSS'] }), prod, intel).epssDelta30d, 0.1);
  });

  it('gives malware no vulnerability numbers', () => {
    const s = rateAdvisory(adv({ id: 'MAL-1', malicious: true, cves: ['CVE-2-EPSS'], cvss: [V31('S:U/C:H/I:H/A:H')] }), prod, intel);
    assert.deepEqual([s.malicious, s.cvss, s.epss, s.kev], [true, undefined, undefined, undefined]);
  });

  it('leaves missing data out instead of guessing', () => {
    for (const s of [
      rateAdvisory(adv({ id: 'A' }), prod, intel),
      rateAdvisory(adv({ id: 'A', cves: ['CVE-9-NONE'] }), prod, intel),
      rateAdvisory(adv({ id: 'A', cves: ['CVE-2-EPSS'] }), prod, undefined),
      rateAdvisory(adv({ id: 'A', cvss: ['CVSS:3.1/AV:N'] }), prod, intel),
    ]) assert.deepEqual(Object.keys(s), ['id', 'cves', 'malicious']);
  });

  it('takes the strongest data when an advisory has several CVEs', () => {
    const s = rateAdvisory(adv({ id: 'A', cves: ['CVE-3-LOW', 'CVE-1-KEV'] }), prod, intel);
    assert.equal(s.kev?.cve, 'CVE-1-KEV');
    assert.equal(s.epss?.epss, 0.9);
  });

  it('picks the nearest fix for the installed version', () => {
    const s = rateAdvisory(
      adv({ id: 'A', npm: [{ name: 'pkg', fixed: ['2.0.1', '1.0.5', '0.9.9'] }] }),
      prod,
      intel,
    );
    assert.equal(s.fix, '1.0.5');
  });
});

describe('buildFindings', () => {
  const pkg = (name: string, dev = false): LockedPackage => ({
    name,
    version: '1.0.0',
    source: 'registry',
    paths: [`node_modules/${name}`],
    dev,
    optional: false,
    hasInstallScript: false,
  });
  const advisories = new Map<string, Advisory>([
    ['K', adv({ id: 'K', cves: ['CVE-1-KEV'], npm: [{ name: 'kev-pkg', fixed: ['1.2.0'] }] })],
    ['L', adv({ id: 'L', severity: 'LOW', npm: [{ name: 'kev-pkg', fixed: ['1.0.1'] }] })],
    ['M', adv({ id: 'M', malicious: true })],
    ['H', adv({ id: 'H', severity: 'HIGH' })],
  ]);
  const byPackage = new Map([
    ['kev-pkg@1.0.0', ['L', 'K']],
    ['evil@1.0.0', ['M']],
    ['plain@1.0.0', ['H']],
  ]);
  const pkgs = [pkg('plain'), pkg('clean'), pkg('kev-pkg'), pkg('evil', true)];

  it('keeps only packages with advisories, most serious first', () => {
    const f = buildFindings(pkgs, byPackage, advisories, intel, 'kev');
    assert.deepEqual(f.map((x) => x.name), ['evil', 'kev-pkg', 'plain']);
  });

  it('orders by malware, KEV, hijack score, CVSS and then EPSS', () => {
    const cvss = (id: string, vector: string, cve?: string) => [id, adv({ id, cvss: [V31(vector)], cves: cve ? [cve] : [] })] as const;
    const all = new Map([
      ...advisories,
      cvss('9.8', 'S:U/C:H/I:H/A:H'),
      cvss('7.5', 'S:U/C:H/I:N/A:N', 'CVE-3-LOW'),
      cvss('7.5+', 'S:U/C:H/I:N/A:N', 'CVE-2-EPSS'),
    ]);
    const by = new Map([['a@1.0.0', ['7.5']], ['b@1.0.0', ['7.5+', '7.5']], ['c@1.0.0', ['9.8', '7.5']], ['d@1.0.0', ['H']], ['kev-pkg@1.0.0', ['K']], ['evil@1.0.0', ['M']]]);
    const signals = new Map<string, Signal[]>([['s@1.0.0', [{ code: 'fresh', text: '', points: 20 }]]]);
    const names = ['a', 'b', 'c', 'd', 's', 'kev-pkg', 'evil'].map((n) => pkg(n));
    const f = buildFindings(names, by, all, intel, 'suspect', signals);
    assert.deepEqual(f.map((x) => x.name), ['evil', 'kev-pkg', 's', 'c', 'b', 'a', 'd']);
    assert.deepEqual([f[3]?.cvss, f[3]?.epss], [9.8, 0.01], 'the highest of each, also from different advisories');
    assert.equal('cvss' in (f[6] ?? {}), false);
  });

  it('gives a fix that closes all advisories', () => {
    const kevPkg = buildFindings(pkgs, byPackage, advisories, intel, 'kev')[1];
    assert.equal(kevPkg?.advisories[0]?.id, 'K');
    assert.equal(kevPkg?.fix, '1.2.0');
    assert.equal(kevPkg?.kev, true);
  });

  it('marks failing findings by the --fail-on policy', () => {
    const failing = (failOn: Parameters<typeof buildFindings>[4]) =>
      buildFindings(pkgs, byPackage, advisories, intel, failOn)
        .filter((f) => f.failing)
        .map((f) => f.name);
    assert.deepEqual(failing('none'), []);
    assert.deepEqual(failing('malware'), ['evil']);
    assert.deepEqual(failing('kev'), ['evil', 'kev-pkg']);
    assert.deepEqual(failing('cvss:7'), ['evil', 'kev-pkg', 'plain'], 'HIGH without a vector is at least 7');
    assert.deepEqual(failing('cvss:7.1'), ['evil', 'kev-pkg']);
    assert.deepEqual(failing('epss:0.5'), ['evil', 'kev-pkg']);
  });

  it('warns about advisories that a policy has no number for', () => {
    const warnings = (failOn: Parameters<typeof buildFindings>[4]) =>
      unjudged(buildFindings(pkgs, byPackage, advisories, intel, failOn), failOn);
    assert.deepEqual(warnings('suspect'), []);
    assert.deepEqual(warnings('cvss:7'), [], 'judged by its level');
    assert.deepEqual(warnings('cvss:8'), ['no CVSS score, so --fail-on cvss:8 could not judge: H (plain@1.0.0)']);
    assert.deepEqual(warnings('cvss:9'), [], 'HIGH is below 9');
    assert.deepEqual(warnings('epss:0.1'), ['no EPSS score, so --fail-on epss:0.1 could not judge: H (plain@1.0.0)']);
  });

  describe('with hijack signals', () => {
    const signals = new Map<string, Signal[]>([
      [
        'clean@1.0.0',
        [
          { code: 'fresh', text: 'published 3 h ago', points: 20 },
          { code: 'new-install-script', text: 'new install script: postinstall "node x.js"', points: 40 },
        ],
      ],
      ['plain@1.0.0', [{ code: 'fresh', text: 'published 3 h ago', points: 20 }]],
    ]);
    const build = (failOn: Parameters<typeof buildFindings>[4]) =>
      buildFindings(pkgs, byPackage, advisories, intel, failOn, signals);

    it('adds packages that have signals but no advisories', () => {
      const clean = build('suspect').find((f) => f.name === 'clean');
      assert.equal(clean?.hijackScore, 60);
      assert.deepEqual(clean?.advisories, []);
      assert.equal(clean?.fix, undefined);
    });

    it('keeps the hijack score apart from the advisories', () => {
      const plain = build('suspect').find((f) => f.name === 'plain');
      assert.equal(plain?.hijackScore, 20);
      assert.equal(plain?.advisories.length, 1);
    });

    it('suspect fails on malware, KEV, or 50+ hijack points', () => {
      const failing = build('suspect').filter((f) => f.failing).map((f) => f.name);
      assert.deepEqual(failing, ['evil', 'kev-pkg', 'clean']);
      assert.deepEqual(
        build('kev').filter((f) => f.failing).map((f) => f.name),
        ['evil', 'kev-pkg'],
      );
    });
  });
});

describe('--fail-on', () => {
  it('parses names and limits', () => {
    assert.equal(parseFailOn('kev'), 'kev');
    assert.equal(parseFailOn('suspect'), 'suspect');
    assert.equal(parseFailOn('cvss:7.0'), 'cvss:7');
    assert.equal(parseFailOn('epss:0.1'), 'epss:0.1');
  });

  it('rejects anything else', () => {
    for (const bad of ['0', '40', '101', 'high', '4.5', '', 'cvss', 'cvss:', 'cvss:0', 'cvss:10.1', 'cvss:-1', 'cvss:7:8', 'epss:0', 'epss:10', 'epss:10%', 'cvss:1e1']) {
      assert.throws(() => parseFailOn(bad), InputError, bad);
    }
  });

  it('kev also fails on malware', () => {
    assert.equal(isFailing({ malicious: true, kev: false, hijackScore: 0, advisories: [] }, 'kev'), true);
  });
});
