import assert from 'node:assert/strict';
import { it } from 'node:test';

import { renderCsv, summaryLine } from '../src/report.ts';
import type { Report } from '../src/scan.ts';
import type { Finding } from '../src/score.ts';

const finding = (over: Partial<Finding>): Finding => ({
  name: 'pkg',
  version: '1.0.0',
  dev: false,
  paths: ['node_modules/pkg'],
  score: 10,
  reasons: [{ text: 'LOW', points: 3 }],
  signals: [],
  hijackScore: 0,
  malicious: false,
  kev: false,
  failing: false,
  advisories: [{ id: 'GHSA-x', cves: [], malicious: false, score: 10, reasons: [] }],
  ...over,
});

const report = (findings: Finding[]): Report => ({
  tool: 'deepwatch',
  version: '0.1.0',
  generatedAt: '2026-12-20T00:00:00.000Z',
  lockfile: 'package-lock.json',
  failOn: 40,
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
    report([finding({ reasons: [{ text: '=HYPERLINK("http://x","y"), click', points: 0 }] })]),
  );
  const row = csv.split('\r\n')[1] ?? '';
  assert.ok(row.includes(`,"'=HYPERLINK(""http://x"",""y""), click",`), row);
});

it('says the verdict and the counts on one line', () => {
  const line = summaryLine(report([finding({})]));
  assert.equal(line, '3 package(s) checked, 1 with advisories, 0 with hijack signals, 0 at --fail-on score >= 40: PASS');
  assert.match(summaryLine(report([finding({ failing: true })]), true), /: \u001b\[1m\u001b\[31mFAIL\u001b\[39m\u001b\[22m$/);
});

it('CSV has the signals with their points, and nothing a terminal would act on', () => {
  const signals = [
    { code: 'fresh' as const, text: 'published 3 h ago', points: 20 },
    { code: 'new-install-script' as const, text: 'new install script: postinstall "node setup.js"', points: 40 },
  ];
  const row = renderCsv(report([finding({ score: 60, hijackScore: 60, signals })])).split('\r\n')[1] ?? '';
  assert.ok(row.endsWith(',60,"published 3 h ago +20; new install script: postinstall ""node setup.js"" +40",,'), row);
  const evil = renderCsv(report([finding({ name: 'evil\u001b]8;;https://x\u0007pkg\u202E' })]));
  assert.ok(!/[\u0000-\u0009\u000b\u000c\u000e-\u001f\u202e]/.test(evil), JSON.stringify(evil));
});
