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
    failing: findings.filter((f) => f.failing).length,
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

it('table shows the score policy and PASS when nothing fails', () => {
  const text = renderTable(report([finding({})]));
  assert.match(
    text,
    /3 package\(s\) checked, 1 with advisories, 0 with hijack signals, 0 at --fail-on score >= 40: PASS\n$/,
  );
  assert.match(text, /^\s+SCORE\s+PACKAGE\s+FIX\s+ADV\s+WHY\n\s+10\s+pkg@1\.0\.0\s+-\s+1\s+LOW \+3\n/);
});

it('shows hijack signals first, then advisory reasons, in WHY and CSV', () => {
  const flagged = finding({
    score: 60,
    hijackScore: 60,
    failing: true,
    signals: [
      { text: 'published 3 h ago', points: 20 },
      { text: 'new install script: postinstall "node setup.js"', points: 40 },
    ],
  });
  const text = renderTable(report([flagged]));
  assert.match(
    text,
    /!\s+60\s+pkg@1\.0\.0\s+-\s+1\s+published 3 h ago \+20; new install script: postinstall "node setup\.js" \+40 \| LOW \+3\n/,
  );
  assert.match(text, /1 with hijack signals, 1 at --fail-on score >= 40: FAIL/);
  const row = renderCsv(report([flagged])).split('\r\n')[1] ?? '';
  assert.ok(row.endsWith(',60,"published 3 h ago +20; new install script: postinstall ""node setup.js"" +40"'), row);
});
