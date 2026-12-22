import assert from 'node:assert/strict';
import { it } from 'node:test';

import { cvssText, percent, ratingText, renderCsv, summaryLine } from '../src/report.ts';
import type { Report } from '../src/scan.ts';
import type { Finding, RatedAdvisory } from '../src/score.ts';

const finding = (over: Partial<Finding>): Finding => ({
  name: 'pkg',
  version: '1.0.0',
  dev: false,
  paths: ['node_modules/pkg'],
  signals: [],
  hijackScore: 0,
  malicious: false,
  kev: false,
  failing: false,
  advisories: [{ id: 'GHSA-x', cves: [], malicious: false }],
  ...over,
});

const report = (findings: Finding[]): Report => ({
  tool: 'deepwatch',
  version: '0.1.0',
  generatedAt: '2026-12-20T00:00:00.000Z',
  lockfile: 'package-lock.json',
  failOn: 'cvss:7',
  failed: findings.some((f) => f.failing),
  summary: {
    packages: 3,
    checked: 3,
    notChecked: 0,
    vulnerable: findings.filter((f) => f.advisories.length > 0).length,
    flagged: findings.filter((f) => f.signals.length > 0).length,
    lockfileIssues: 0,
    contentChecked: 0,
    failing: findings.filter((f) => f.failing).length,
    allowed: 0,
  },
  warnings: [],
  findings,
});

it('CSV neutralizes spreadsheet formulas and quotes commas and quotes', () => {
  const csv = renderCsv(
    report([finding({ signals: [{ code: 'fresh', text: '=HYPERLINK("http://x","y"), click', points: 0 }] })]),
  );
  const row = csv.split('\r\n')[1] ?? '';
  assert.ok(row.includes(`,"'=HYPERLINK(""http://x"",""y""), click",`), row);
});

it('says the verdict and the counts on one line', () => {
  const line = summaryLine(report([finding({})]));
  assert.equal(line, '3 package(s) checked, 1 with advisories, 0 with hijack signals, 0 at --fail-on cvss:7: PASS');
  assert.match(summaryLine(report([finding({ failing: true })]), true), /: \u001b\[1m\u001b\[31mFAIL\u001b\[39m\u001b\[22m$/);
});

it('CSV has the signals with their points, and nothing a terminal would act on', () => {
  const signals = [
    { code: 'fresh' as const, text: 'published 3 h ago', points: 20 },
    { code: 'new-install-script' as const, text: 'new install script: postinstall "node setup.js"', points: 40 },
  ];
  const row = renderCsv(report([finding({ hijackScore: 60, signals })])).split('\r\n')[1] ?? '';
  assert.ok(row.endsWith(',60,"published 3 h ago +20; new install script: postinstall ""node setup.js"" +40",,'), row);
  const evil = renderCsv(report([finding({ name: 'evil\u001b]8;;https://x\u0007pkg\u202E' })]));
  assert.ok(!/[\u0000-\u0009\u000b\u000c\u000e-\u001f\u202e]/.test(evil), JSON.stringify(evil));
});

it('CSV has the numbers of the public sources in columns of their own, empty without data', () => {
  const [header = '', rated = '', none = ''] = renderCsv(report([finding({ cvss: 9.8, epss: 0.21, kev: true }), finding({})])).split('\r\n');
  const column = (row: string, name: string) => row.split(',')[header.split(',').indexOf(name)];
  assert.deepEqual(['kev', 'max_cvss', 'max_epss'].map((c) => column(rated, c)), ['true', '9.8', '0.21']);
  assert.deepEqual(['kev', 'max_cvss', 'max_epss'].map((c) => column(none, c)), ['false', '', '']);
});

it('rates an advisory by its CVSS, EPSS and KEV, and names what is missing', () => {
  const rate = (over: Partial<RatedAdvisory>) => ratingText({ id: 'GHSA-x', cves: [], malicious: false, ...over });
  const cvss = (score: number) => ({ score, version: '3.1' as const, vector: '' });
  assert.equal(rate({ cvss: cvss(7.5), epss: { epss: 0.00123, percentile: 0.4 } }), 'CVSS 7.5 HIGH, EPSS 0.12%');
  assert.equal(
    rate({ cvss: cvss(10), epss: { epss: 0.94, percentile: 1 }, epssDelta30d: 0.1, kev: { cve: 'C', dateAdded: '2025-12-05', knownRansomware: true } }),
    'CVSS 10.0 CRITICAL, EPSS 94% (up from 84% in 30 days), in CISA KEV since 2025-12-05, used by ransomware',
  );
  assert.equal(rate({ severity: 'MODERATE' }), 'MODERATE (no CVSS score), no EPSS score');
  assert.equal(rate({}), 'no CVSS score, no EPSS score');
  assert.equal(rate({ malicious: true, severity: 'CRITICAL' }), 'malware');
  assert.deepEqual([0, 0.1, 3.9, 4, 6.9, 7, 8.9, 9].map((s) => cvssText(s).split(' ')[2]), ['NONE', 'LOW', 'LOW', 'MEDIUM', 'MEDIUM', 'HIGH', 'HIGH', 'CRITICAL']);
  assert.deepEqual([0, 0.00001, 0.0004, 0.05, 0.996].map(percent), ['0%', '<0.01%', '0.04%', '5%', '100%']);
});
