import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { bestCvss, cvssOf } from '../../src/advisories/cvss.ts';

const score = (vector: string) => cvssOf(vector)?.score;

describe('cvssOf', () => {
  // The scores GitHub publishes for real npm advisories.
  it('scores CVSS 3 as published', () => {
    const published: Array<[string, number]> = [
      ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10],
      ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
      ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 7.5],
      ['CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', 7.4],
      ['CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
      ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0],
    ];
    for (const [vector, expected] of published) assert.equal(score(vector), expected, vector);
  });

  it('scores CVSS 4.0 as published, with its threat metric and halves rounded up', () => {
    const published: Array<[string, number]> = [
      ['CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H', 10],
      ['CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 9.3],
      ['CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N', 8.2],
      ['CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:A/VC:N/VI:H/VA:L/SC:N/SI:N/SA:N', 5.7],
      ['CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N', 0],
    ];
    for (const [vector, expected] of published) assert.equal(score(vector), expected, vector);
    const base = published[1]?.[0] as string;
    assert.equal(score(`${base}/E:A`), 9.3);
    assert.ok((score(`${base}/E:P`) as number) < 9.3);
    assert.ok((score(`${base}/E:U`) as number) < (score(`${base}/E:P`) as number));
    assert.equal(score(`${base}/`), 9.3, 'a slash at the end');
  });

  it('reads nothing from a vector that is not valid', () => {
    const v3 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
    const v4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
    const bad = ['', 'CVSS:3.1', '9.8', 'AV:N/AC:L/Au:N/C:P/I:P/A:P', v3.replace('/A:H', ''), v3.replace('AV:N', 'AV:X'), v3.replace('AV:N', 'AV:NA'),
      `${v3}/AV:N`, v3.replace('3.1', '5.0'), v4.replace('/AT:N', ''), `${v4}/E:Z`, `${v4}/E`, v4.replace('SI:N', 'SI:S')];
    for (const vector of bad) assert.equal(cvssOf(vector), undefined, vector);
  });
});

it('bestCvss takes the newest version that can be read', () => {
  const v3 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
  const v4 = 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N';
  assert.deepEqual(bestCvss([v3, v4]), { score: 8.2, version: '4.0', vector: v4 });
  assert.equal(bestCvss([v3, 'CVSS:4.0/AV:N'])?.score, 9.8);
  assert.equal(bestCvss([]), undefined);
});
