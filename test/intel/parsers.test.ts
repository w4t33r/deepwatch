import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { ServiceError } from '../../src/errors.ts';
import { parseEpssCsv } from '../../src/intel/epss.ts';
import { parseKev } from '../../src/intel/kev.ts';

const kevText = readFileSync(new URL('../fixtures/intel/kev-sample.json', import.meta.url), 'utf8');

describe('parseKev', () => {
  const kev = parseKev(kevText);

  it('reads catalog version and release time', () => {
    assert.equal(kev.version, '2026.12.18');
    assert.equal(kev.released, '2026-12-18T19:46:51.5617Z');
  });

  it('keeps valid records, six-digit CVE numbers included, and skips malformed ones', () => {
    assert.deepEqual([...kev.entries.keys()], ['CVE-2021-44228', 'CVE-2026-152070']);
  });

  it('maps ransomware use and dates', () => {
    assert.deepEqual(kev.entries.get('CVE-2021-44228'), {
      cve: 'CVE-2021-44228',
      dateAdded: '2021-12-10',
      dueDate: '2021-12-24',
      knownRansomware: true,
      name: 'Apache Log4j2 Remote Code Execution Vulnerability',
    });
    assert.equal(kev.entries.get('CVE-2026-152070')?.knownRansomware, false);
  });

  it('rejects junk and an empty catalog', () => {
    assert.throws(() => parseKev('<html>'), ServiceError);
    assert.throws(() => parseKev('{}'), ServiceError);
    assert.throws(() => parseKev('{"vulnerabilities":[]}'), ServiceError);
  });
});

const csv = (lines: string[]): string =>
  ['#model_version:v2026.06.15,score_date:2026-12-20T12:00:21Z', 'cve,epss,percentile', ...lines]
    .join('\n')
    .concat('\n');

describe('parseEpssCsv', () => {
  const text = csv(['CVE-1999-0001,0.04753,0.92316', 'CVE-2021-44228,0.99999,1']);

  it('reads score date, model and rows', () => {
    const table = parseEpssCsv(text);
    assert.equal(table.scoreDate, '2026-12-20');
    assert.equal(table.modelVersion, 'v2026.06.15');
    assert.equal(table.rows, 2);
    assert.deepEqual(table.scores.get('CVE-1999-0001'), { epss: 0.04753, percentile: 0.92316 });
  });

  it('keeps only wanted CVEs but still counts every row', () => {
    const table = parseEpssCsv(text, new Set(['CVE-2021-44228', 'CVE-2000-0000']));
    assert.deepEqual([...table.scores.keys()], ['CVE-2021-44228']);
    assert.equal(table.rows, 2);
  });

  it('accepts CRLF line endings', () => {
    assert.equal(parseEpssCsv(text.replaceAll('\n', '\r\n')).scores.size, 2);
  });

  it('rejects a missing score date, a wrong header, bad numbers and an empty file', () => {
    assert.throws(() => parseEpssCsv('cve,epss,percentile\n'), ServiceError);
    assert.throws(
      () => parseEpssCsv('#score_date:2026-12-20T00:00:00Z\ncve,score\nCVE-1-1,0.1\n'),
      ServiceError,
    );
    assert.throws(() => parseEpssCsv(csv(['CVE-1999-0001,1.5,0.9'])), ServiceError);
    assert.throws(() => parseEpssCsv(csv(['CVE-1999-0001,abc,0.9'])), ServiceError);
    assert.throws(() => parseEpssCsv(csv([])), ServiceError);
  });
});
