import assert from 'node:assert/strict';
import { it } from 'node:test';

import { renderCsv, renderTable } from '../src/report.ts';
import type { Report } from '../src/scan.ts';
import type { Finding } from '../src/score.ts';

const finding = (over: Partial<Finding>): Finding => ({
  name: 'pkg',
  version: '1.0.0',
  dev: false,
  paths: ['node_modules/pkg'],
  score: 10,
  reasons: [{ text: 'LOW', points: 3 }],
  malicious: false,
  kev: false,
  failing: false,
  advisories: [{ id: 'GHSA-x', cves: [], malicious: false, score: 10, reasons: [] }],
  ...over,
});

const report = (findings: Finding[]): Report => ({
  tool: 'deepwatch',
  generatedAt: '2026-12-20T00:00:00.000Z',
  lockfile: 'package-lock.json',
  failOn: 40,
  failed: findings.some((f) => f.failing),
  summary: { packages: 3, checked: 3, notChecked: 0, vulnerable: findings.length, failing: 0 },
  warnings: [],
  findings,
});

it('CSV neutralizes spreadsheet formulas and quotes commas and quotes', () => {
  const csv = renderCsv(
    report([finding({ reasons: [{ text: '=HYPERLINK("http://x","y"), click', points: 0 }] })]),
  );
  const row = csv.split('\r\n')[1];
  assert.equal(row?.endsWith(`"'=HYPERLINK(""http://x"",""y""), click"`), true, row);
});

it('table shows the score policy and PASS when nothing fails', () => {
  const text = renderTable(report([finding({})]));
  assert.match(text, /3 package\(s\) checked, 1 with advisories, 0 at --fail-on score >= 40: PASS\n$/);
  assert.match(text, /^\s+SCORE\s+PACKAGE\s+FIX\s+ADV\s+WHY\n\s+10\s+pkg@1\.0\.0\s+-\s+1\s+LOW \+3\n/);
});
