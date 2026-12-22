import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { annotations, code, command, diagram, escapeData, escapeProperty, md, stepSummary } from '../src/github.ts';
import type { Report } from '../src/scan.ts';
import type { Finding } from '../src/score.ts';

const finding = (over: Partial<Finding> = {}): Finding => ({
  name: 'pkg',
  version: '1.0.0',
  dev: false,
  paths: ['node_modules/pkg'],
  signals: [],
  hijackScore: 0,
  malicious: false,
  kev: false,
  failing: false,
  advisories: [{ id: 'GHSA-x', cves: [], malicious: false, summary: 'Bad thing', cvss: { score: 7.5, version: '3.1', vector: '' }, epss: { epss: 0.012, percentile: 0.9 } }],
  cvss: 7.5,
  epss: 0.012,
  line: 12,
  ...over,
});

const report = (findings: Finding[], over: Partial<Report> = {}): Report => ({
  tool: 'deepwatch',
  version: '0.1.0',
  generatedAt: '2026-12-21T00:00:00.000Z',
  lockfile: '/repo/app/package-lock.json',
  failOn: 'suspect',
  failed: findings.some((f) => f.failing),
  summary: { packages: 3, checked: 3, notChecked: 0, vulnerable: 1, flagged: 0, lockfileIssues: 0, contentChecked: 0, failing: 0, allowed: 0 },
  warnings: [],
  findings,
  ...over,
});

describe('workflow command escaping', () => {
  it('escapes %, CR and LF in messages, and also : and , in properties', () => {
    assert.equal(escapeData('100% done\r\nnext'), '100%25 done%0D%0Anext');
    assert.equal(escapeProperty('a: b, c'), 'a%3A b%2C c');
    assert.equal(
      command('error', { file: 'package-lock.json', line: 3, title: 'deepwatch: x' }, 'one\ntwo'),
      '::error file=package-lock.json,line=3,title=deepwatch%3A x::one%0Atwo',
    );
    assert.equal(command('warning', { line: 3, title: 't' }, 'm'), '::warning title=t::m', 'no line without a file');
  });
});

describe('annotations', () => {
  it('puts errors and warnings on the lockfile line, relative to the workspace', () => {
    const failing = finding({ name: 'evil', failing: true, malicious: true, line: 40 });
    const { lines, leftOut } = annotations(report([failing, finding()]), '/repo', '/');
    assert.equal(leftOut, 0);
    assert.match(lines[0] ?? '', /^::error file=app\/package-lock\.json,line=40,title=deepwatch%3A MALWARE evil@1\.0\.0::/);
    assert.match(lines[0] ?? '', /What to do:%0A1\. Do not install it\./);
    assert.equal(
      lines[1],
      '::warning file=app/package-lock.json,line=12,title=deepwatch%3A pkg@1.0.0%2C CVSS 7.5 HIGH::GHSA-x: CVSS 7.5 HIGH, EPSS 1.2%25',
    );
  });

  it('leaves the file out for a lockfile outside the workspace, and resolves a relative one', () => {
    assert.match(annotations(report([finding()]), '/elsewhere', '/').lines[0] ?? '', /^::warning title=/);
    const relative = report([finding()], { lockfile: 'package-lock.json' });
    assert.match(annotations(relative, '/repo', '/repo/app').lines[0] ?? '', /^::warning file=app\/package-lock\.json,/);
  });

  it('keeps text from outside on one command line', () => {
    const evil = finding({
      name: 'evil\n::stop-commands::token\r\n::add-mask::x',
      signals: [{ code: 'fresh', text: 'line\n::error::spoofed %0A', points: 1 }],
      advisories: [],
    });
    const [line] = annotations(report([evil]), '/repo', '/').lines;
    assert.equal(line?.split('\n').length, 1);
    // In the title even `:` is escaped; in the message the text's own `::` stay inside one line.
    assert.match(line ?? '', /title=deepwatch%3A evil %3A%3Astop-commands%3A%3Atoken %3A%3Aadd-mask%3A%3Ax@1\.0\.0%2C CVSS 7\.5 HIGH::/);
    assert.match(line ?? '', /::line ::error::spoofed %250A \+1$/, 'a literal %0A stays literal');
  });

  it('annotates at most 10 errors and 10 warnings, and counts the rest', () => {
    const many = [
      ...Array.from({ length: 12 }, (_, i) => finding({ name: `bad${i}`, failing: true })),
      ...Array.from({ length: 11 }, (_, i) => finding({ name: `meh${i}` })),
    ];
    const { lines, leftOut } = annotations(report(many), '/repo', '/');
    assert.equal(lines.filter((l) => l.startsWith('::error')).length, 10);
    assert.equal(lines.filter((l) => l.startsWith('::warning')).length, 10);
    assert.equal(leftOut, 3);
  });
});

describe('stepSummary', () => {
  it('gives the verdict, what to do, the findings and the warnings', () => {
    const tampered = finding({
      name: 'lodash',
      failing: true,
      hijackScore: 60,
      advisories: [],
      cvss: undefined,
      epss: undefined,
      signals: [{ code: 'lockfile-url-mismatch', text: 'lockfile URL is for another package', points: 60, url: 'registry.npmjs.org/@evil/lodash/-/lodash-1.0.0.tgz' }],
    });
    const text = stepSummary(report([tampered, finding()], { warnings: ['careful'] }), 2);
    assert.match(text, /^## deepwatch: FAIL\n\n`\/repo\/app\/package-lock\.json`: 3 package\(s\) checked/);
    assert.match(text, /\n### Action required\n\n\*\*LOCKFILE\*\* `lodash@1\.0\.0` at `node_modules\/pkg`\n/);
    assert.match(text, /\n2\. Find the change: `git log -p -S registry\.npmjs\.org\/@evil\/lodash\/-\/lodash-1\.0\.0\.tgz -- \/repo\/app\/package-lock\.json`\n/);
    assert.match(text, /\n\| \*\*!\*\* \| `lodash@1\.0\.0` \| - \| - \| - \| 60 \| - \| lockfile URL is for another package \+60 \|\n/);
    assert.match(text, /\n\|  \| `pkg@1\.0\.0` \| 7\.5 \| 1\.2% \| - \| - \| - \| GHSA-x: Bad thing \|\n/);
    assert.match(text, /\n### Warnings\n\n- careful\n/);
    assert.match(text, /_deepwatch 0\.1\.0\. 2 finding\(s\) without an annotation: GitHub shows 10 of each kind_\n$/);
  });

  it('shows text from outside as text: no links, images, HTML or broken table cells', () => {
    const evil = finding({
      name: 'evil|`x`',
      signals: [{ code: 'fresh', text: '[click](https://evil.example) ![t](https://evil.example/p.png) <img src=x> &lt;b&gt;', points: 0 }],
    });
    const text = stepSummary(report([evil]));
    assert.match(text, /\\\[click\\\]\(https:\/\/evil\.example\) !\\\[t\\\]\(https:\/\/evil\.example\/p\.png\) \\<img src=x\\> \\&lt;b\\&gt;/);
    assert.match(text, /\| ``evil\\\|`x`@1\.0\.0`` \|/);
  });

  it('counts findings beyond the table limit', () => {
    const many = Array.from({ length: 53 }, (_, i) => finding({ name: `p${i}` }));
    assert.match(stepSummary(report(many)), /_and 3 more finding\(s\): see the JSON report_/);
  });
});

describe('diagram', () => {
  const bad = (name: string, path: string[], over: Partial<Finding> = {}) =>
    finding({ name, failing: true, introducedPath: path, ...over });

  it('draws the chain to each failing package once, with what is known on the way', () => {
    const text = stepSummary(
      report([
        bad('evil', ['kit@1.0.0', 'axios@1.14.1', 'evil@1.0.0'], { malicious: true }),
        bad('worse', ['kit@1.0.0', 'worse@1.0.0']),
        finding({ name: 'axios', version: '1.14.1', hijackScore: 45 }),
      ]),
    );
    const block = /\n### How they get in\n\n```mermaid\n([^]*?)\n```\n/.exec(text)?.[1];
    assert.equal(
      block,
      [
        'graph LR',
        '  project(["this project"])',
        '  n0["kit@1.0.0"]',
        '  project --> n0',
        '  n1["axios@1.14.1<br/>CVSS 7.5 HIGH, hijack score 45"]',
        '  n0 --> n1',
        '  n2["evil@1.0.0<br/>MALWARE"]',
        '  n1 --> n2',
        '  n3["worse@1.0.0<br/>VULNERABLE, CVSS 7.5 HIGH"]',
        '  n0 --> n3',
        '  classDef failing fill:#cf222e,stroke:#82071e,color:#ffffff',
        '  class n2,n3 failing',
      ].join('\n'),
    );
  });

  it('is left out when nothing fails or no chain is known', () => {
    assert.deepEqual(diagram(report([finding({ introducedPath: ['pkg@1.0.0'] })])), []);
    assert.deepEqual(diagram(report([finding({ failing: true })])), []);
  });

  it('keeps text from outside inside its label', () => {
    const name = 'x"]\n```\n<img src=x> `a` #35; [b](https://evil.example) %%{init}%% \u202e';
    const lines = diagram(report([bad(name, [`${name}@1.0.0`])]));
    const label = lines.find((l) => l.startsWith('  n0['));
    assert.match(label ?? '', /^  n0\["[\w@/.+~ #;-]*<br\/>[\w., ]+"\]$/);
    assert.equal(lines.filter((l) => l.startsWith('```')).length, 2);
  });

  it('shortens a long chain and draws at most 10 packages', () => {
    const chain = Array.from({ length: 5000 }, (_, i) => `p${i}@1.0.0`);
    const lines = diagram(report([bad('p4999', chain)]));
    assert.ok(lines.length < 30);
    assert.ok(lines.includes('  n3 -. "4992 more" .-> n4'));
    assert.ok(lines.some((l) => l.includes('p4999@1.0.0')));
    const many = Array.from({ length: 12 }, (_, i) => bad(`q${i}`, [`q${i}@1.0.0`]));
    assert.match(diagram(report(many)).at(-1) ?? '', /2 more not drawn_$/);
  });
});

describe('md and code', () => {
  it('escapes Markdown in prose, and fences code longer than its backticks', () => {
    assert.equal(md('a_b *c* <d> [e] f|g ~h~ &i'), 'a\\_b \\*c\\* \\<d\\> \\[e\\] f\\|g \\~h\\~ \\&i');
    assert.equal(code('plain'), '`plain`');
    assert.equal(code('a`b'), '``a`b``');
    assert.equal(code('`x'), '`` `x ``');
    assert.equal(code('a|b', true), '`a\\|b`');
  });
});
