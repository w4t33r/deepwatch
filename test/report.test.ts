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
      { code: 'fresh', text: 'published 3 h ago', points: 20 },
      { code: 'new-install-script', text: 'new install script: postinstall "node setup.js"', points: 40 },
    ],
  });
  const text = renderTable(report([flagged]));
  assert.match(
    text,
    /!\s+60\s+pkg@1\.0\.0\s+-\s+1\s+published 3 h ago \+20; new install script: postinstall "node setup\.js" \+40 \| LOW \+3\n/,
  );
  assert.match(text, /1 with hijack signals, 1 at --fail-on score >= 40: FAIL/);
  const row = renderCsv(report([flagged])).split('\r\n')[1] ?? '';
  assert.ok(row.endsWith(',60,"published 3 h ago +20; new install script: postinstall ""node setup.js"" +40",,'), row);
});

it('prints names and reasons from outside without escapes or bidi characters', () => {
  const evil = finding({
    name: 'evil\u001b]8;;https://x\u0007pkg\u202E',
    reasons: [{ text: 'summary\u001b[2J', points: 3 }],
  });
  const text = renderTable(report([evil]));
  assert.ok(!/[\u0000-\u0009\u000b-\u001f\u202e]/.test(text), JSON.stringify(text));
  // What was hidden shows up as a gap.
  assert.match(text, /evil \]8;;https:\/\/x pkg @1\.0\.0/);
  const csv = renderCsv(report([evil]));
  assert.ok(!/[\u0000-\u0009\u000b\u000c\u000e-\u001f\u202e]/.test(csv), JSON.stringify(csv));
});

it('puts the action block between the table and the summary, only when something fails', () => {
  const failing = finding({ failing: true, fix: '1.0.2' });
  const text = renderTable(report([failing]));
  assert.match(text, /\n\nACTION REQUIRED: 1 package\(s\)\n\nVULNERABLE  pkg@1\.0\.0\n  at   node_modules\/pkg\n  why  GHSA-x, https:\/\/osv\.dev\/vulnerability\/GHSA-x\n  do   Upgrade to 1\.0\.2\.\n\n3 package/);
  assert.doesNotMatch(renderTable(report([finding({})])), /ACTION REQUIRED/);
});

it('colors failing rows, the action block and the verdict, without moving the columns', () => {
  const rows = [finding({ name: 'evil', failing: true, malicious: true, score: 100 }), finding({})];
  const plain = renderTable(report(rows));
  const colored = renderTable(report(rows), true);
  assert.equal(colored.replace(/\u001b\[\d+m/g, ''), plain);
  assert.match(colored, /^\u001b\[31m!\u001b\[39m  \u001b\[31m  100\u001b\[39m  evil@1\.0\.0/m);
  assert.match(colored, /\u001b\[31m\u001b\[1mMALWARE\u001b\[22m\u001b\[39m  evil@1\.0\.0/);
  assert.match(colored, /: \u001b\[1m\u001b\[31mFAIL\u001b\[39m\u001b\[22m\n$/);
  assert.doesNotMatch(plain, /\u001b/);
});
