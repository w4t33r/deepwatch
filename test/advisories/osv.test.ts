import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { fixedVersions, parseAdvisory, queryOsv } from '../../src/advisories/osv.ts';
import { ServiceError } from '../../src/errors.ts';
import { fakeFetch, type Call } from '../helpers/fake-fetch.ts';

const fixtures = new URL('../fixtures/osv/', import.meta.url);
const readFixture = (path: string): unknown =>
  JSON.parse(readFileSync(new URL(path, fixtures), 'utf8'));
const http = { attempts: 1 };

/** Serves responses recorded from api.osv.dev on 2026-12-20. */
function recordedOsv(call: Call) {
  if (call.url.endsWith('/v1/querybatch')) return { body: readFixture('querybatch.json') };
  const id = decodeURIComponent(call.url.split('/v1/vulns/')[1] ?? '');
  return { body: readFixture(`vulns/${id}.json`) };
}

const recordedPkgs = [
  { name: 'lodash', version: '4.17.20' },
  { name: 'ua-parser-js', version: '0.7.29' },
  { name: 'flatmap-stream', version: '0.1.1' },
  { name: 'left-pad', version: '1.3.0' },
];

describe('queryOsv on recorded responses', async () => {
  const { fetch, calls } = fakeFetch(recordedOsv);
  const result = await queryOsv(recordedPkgs, { http: { ...http, fetch } });

  it('sends one npm querybatch, then one GET per unique advisory', () => {
    assert.equal(calls[0]?.method, 'POST');
    assert.deepEqual((calls[0]?.body as { queries: unknown[] }).queries[0], {
      package: { name: 'lodash', ecosystem: 'npm' },
      version: '4.17.20',
    });
    assert.equal(calls.length, 1 + 8);
  });

  it('maps packages to advisory ids; a clean package is absent', () => {
    assert.deepEqual(result.byPackage.get('lodash@4.17.20'), [
      'GHSA-29mw-wpgm-hmr9',
      'GHSA-35jh-r3h4-6jhm',
      'GHSA-r5fr-rjxr-66jc',
      'GHSA-xxjr-mmjv-4gpg',
    ]);
    assert.deepEqual(result.byPackage.get('ua-parser-js@0.7.29'), ['GHSA-pjwm-rvh2-c87w']);
    assert.equal(result.byPackage.get('flatmap-stream@0.1.1')?.length, 3);
    assert.equal(result.byPackage.has('left-pad@1.3.0'), false);
  });

  it('extracts CVEs, GHSA level, CVSS vector and fixed versions', () => {
    const adv = result.advisories.get('GHSA-35jh-r3h4-6jhm');
    assert.ok(adv);
    assert.deepEqual(adv.cves, ['CVE-2021-23337']);
    assert.equal(adv.severity, 'HIGH');
    assert.equal(adv.cvss.length, 1);
    assert.ok(adv.cvss[0]?.startsWith('CVSS:3.1/'));
    assert.equal(adv.malicious, false);
    assert.deepEqual(fixedVersions(adv, 'lodash'), ['4.17.21']);
  });

  it('flags malware by MAL- id or CWE-506', () => {
    assert.equal(result.advisories.get('MAL-2025-20690')?.malicious, true);
    assert.equal(result.advisories.get('GHSA-pjwm-rvh2-c87w')?.malicious, true);
    assert.equal(result.advisories.get('GHSA-9x64-5r7x-2q53')?.malicious, true);
  });

  it('leaves severity out when the source gives none', () => {
    assert.equal(result.advisories.get('MAL-2025-20690')?.severity, undefined);
  });
});

describe('queryOsv paging and batching', () => {
  it('re-asks only the paged query, with its page_token, and merges the pages', async () => {
    const { fetch, calls } = fakeFetch((call) => {
      if (call.method === 'GET') return { body: { id: call.url.split('/').pop() } };
      const queries = (call.body as { queries: Array<{ page_token?: string }> }).queries;
      if (queries.length === 2) {
        return { body: { results: [{ vulns: [{ id: 'A-1' }], next_page_token: 'p2' }, {}] } };
      }
      assert.equal(queries[0]?.page_token, 'p2');
      return { body: { results: [{ vulns: [{ id: 'A-2' }] }] } };
    });
    const result = await queryOsv(
      [
        { name: 'a', version: '1.0.0' },
        { name: 'b', version: '1.0.0' },
      ],
      { http: { ...http, fetch } },
    );
    assert.deepEqual(result.byPackage.get('a@1.0.0'), ['A-1', 'A-2']);
    assert.equal(calls.filter((c) => c.method === 'POST').length, 2);
  });

  it('splits queries into batches of batchSize', async () => {
    const { fetch, calls } = fakeFetch((call) => {
      const n = (call.body as { queries: unknown[] }).queries.length;
      return { body: { results: Array.from({ length: n }, () => ({})) } };
    });
    const pkgs = ['a', 'b', 'c'].map((name) => ({ name, version: '1.0.0' }));
    await queryOsv(pkgs, { batchSize: 2, http: { ...http, fetch } });
    assert.deepEqual(
      calls.map((c) => (c.body as { queries: unknown[] }).queries.length),
      [2, 1],
    );
  });

  it('drops withdrawn advisories', async () => {
    const { fetch } = fakeFetch((call) =>
      call.method === 'POST'
        ? { body: { results: [{ vulns: [{ id: 'W-1' }] }] } }
        : { body: { id: 'W-1', withdrawn: '2026-01-01T00:00:00Z' } },
    );
    const result = await queryOsv([{ name: 'a', version: '1.0.0' }], { http: { ...http, fetch } });
    assert.equal(result.byPackage.size, 0);
    assert.equal(result.advisories.size, 0);
  });

  it('fails with ServiceError when the result count does not match', async () => {
    const { fetch } = fakeFetch(() => ({ body: { results: [] } }));
    await assert.rejects(
      queryOsv([{ name: 'a', version: '1.0.0' }], { http: { ...http, fetch } }),
      ServiceError,
    );
  });
});

describe('parseAdvisory', () => {
  it('rejects a record without an id', () => {
    assert.throws(() => parseAdvisory({ summary: 'x' }), ServiceError);
  });

  it('ignores affected entries from other ecosystems', () => {
    const adv = parseAdvisory(readFixture('vulns/GHSA-35jh-r3h4-6jhm.json'));
    assert.ok(adv);
    assert.deepEqual(
      adv.npm.map((a) => a.name),
      ['lodash', 'lodash-es', 'lodash.template', 'lodash-template'],
    );
  });
});
