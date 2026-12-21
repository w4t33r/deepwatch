import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { Advisory } from '../src/advisories/types.ts';
import { InputError } from '../src/errors.ts';
import type { Intel } from '../src/intel/cache.ts';
import { buildFindings, isFailing, parseFailOn, scoreAdvisory } from '../src/score.ts';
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
const points = (r: { text: string; points: number }[]) => r.map((x) => `${x.text} ${x.points}`);

describe('scoreAdvisory', () => {
  it('scores malware 100, even as a dev dependency', () => {
    const s = scoreAdvisory(adv({ id: 'MAL-1', malicious: true }), { ...prod, dev: true }, intel);
    assert.equal(s.score, 100);
    assert.deepEqual(points(s.reasons), ['malware (MAL-1) 100']);
  });

  it('adds KEV, ransomware, EPSS and severity, with a reason for each', () => {
    const s = scoreAdvisory(adv({ id: 'A', cves: ['CVE-1-KEV'], severity: 'CRITICAL' }), prod, intel);
    assert.deepEqual(points(s.reasons), [
      'in CISA KEV since 2021-12-10 50',
      'used in ransomware campaigns 10',
      'EPSS 0.90 (top 0.1%) 27',
      'CRITICAL 20',
    ]);
    assert.equal(s.score, 100, '107 is capped at 100');
  });

  it('adds points for a rising EPSS', () => {
    const s = scoreAdvisory(adv({ id: 'A', cves: ['CVE-2-EPSS'], severity: 'HIGH' }), prod, intel);
    assert.deepEqual(points(s.reasons), [
      'EPSS 0.20 (top 3%) 6',
      'EPSS +0.10 in 30 days 5',
      'HIGH 15',
    ]);
    assert.equal(s.score, 26);
    assert.equal(s.epssDelta30d, 0.1);
  });

  it('says "no data" instead of guessing', () => {
    const noCve = scoreAdvisory(adv({ id: 'A' }), prod, intel);
    assert.deepEqual(points(noCve.reasons), ['no CVE: no KEV/EPSS data 0', 'no severity data 0']);
    const noEpss = scoreAdvisory(adv({ id: 'A', cves: ['CVE-9-NONE'], severity: 'LOW' }), prod, intel);
    assert.deepEqual(points(noEpss.reasons), ['no EPSS score 0', 'LOW 3']);
    const noIntel = scoreAdvisory(adv({ id: 'A', cves: ['CVE-2-EPSS'] }), prod, undefined);
    assert.deepEqual(points(noIntel.reasons), ['no KEV/EPSS data 0', 'no severity data 0']);
  });

  it('halves a vulnerability in a dev-only package', () => {
    const s = scoreAdvisory(
      adv({ id: 'A', cves: ['CVE-3-LOW'], severity: 'HIGH' }),
      { ...prod, dev: true },
      intel,
    );
    assert.deepEqual(points(s.reasons), ['EPSS 0.01 (top 50%) 0', 'HIGH 15', 'dev-only dependency -8']);
    assert.equal(s.score, 7);
  });

  it('does not discount a KEV vulnerability in a dev-only package', () => {
    const advisory = adv({ id: 'A', cves: ['CVE-1-KEV'], severity: 'MODERATE' });
    const dev = scoreAdvisory(advisory, { ...prod, dev: true }, intel);
    assert.deepEqual(points(dev.reasons), [
      'in CISA KEV since 2021-12-10 50',
      'used in ransomware campaigns 10',
      'EPSS 0.90 (top 0.1%) 27',
      'MODERATE 8',
      'dev-only, no discount: exploited in the wild 0',
    ]);
    assert.equal(dev.score, 95);
    assert.equal(dev.score, scoreAdvisory(advisory, prod, intel).score);
  });

  it('takes the strongest signal when an advisory has several CVEs', () => {
    const s = scoreAdvisory(adv({ id: 'A', cves: ['CVE-3-LOW', 'CVE-1-KEV'] }), prod, intel);
    assert.equal(s.kev?.cve, 'CVE-1-KEV');
    assert.equal(s.epss?.epss, 0.9);
  });

  it('picks the nearest fix for the installed version', () => {
    const s = scoreAdvisory(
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

  it('keeps only packages with advisories, highest score first', () => {
    const f = buildFindings(pkgs, byPackage, advisories, intel, 'kev');
    assert.deepEqual(
      f.map((x) => `${x.name} ${x.score}`),
      ['evil 100', 'kev-pkg 87', 'plain 15'],
    );
  });

  it('reports the top advisory reasons and a fix that closes all advisories', () => {
    const kevPkg = buildFindings(pkgs, byPackage, advisories, intel, 'kev')[1];
    assert.equal(kevPkg?.advisories[0]?.id, 'K');
    assert.equal(kevPkg?.reasons[0]?.text, 'in CISA KEV since 2021-12-10');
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
    assert.deepEqual(failing(15), ['evil', 'kev-pkg', 'plain']);
    assert.deepEqual(failing(16), ['evil', 'kev-pkg']);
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

    it('adds packages that have signals but no advisories, scored by the signals', () => {
      const clean = build('suspect').find((f) => f.name === 'clean');
      assert.equal(clean?.score, 60);
      assert.equal(clean?.hijackScore, 60);
      assert.deepEqual(clean?.advisories, []);
      assert.equal(clean?.fix, undefined);
    });

    it('takes the higher of the advisory and hijack scores', () => {
      const plain = build('suspect').find((f) => f.name === 'plain');
      assert.equal(plain?.score, 20);
      assert.equal(plain?.hijackScore, 20);
      assert.equal(plain?.signals.length, 1);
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
  it('parses names and scores', () => {
    assert.equal(parseFailOn('kev'), 'kev');
    assert.equal(parseFailOn('suspect'), 'suspect');
    assert.equal(parseFailOn('40'), 40);
  });

  it('rejects anything else', () => {
    for (const bad of ['0', '101', 'high', '4.5', '']) {
      assert.throws(() => parseFailOn(bad), InputError, bad);
    }
  });

  it('kev also fails on malware', () => {
    assert.equal(isFailing({ malicious: true, kev: false, score: 100, hijackScore: 0 }, 'kev'), true);
  });
});
