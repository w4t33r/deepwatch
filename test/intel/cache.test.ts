import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';

import { InputError, ServiceError } from '../../src/errors.ts';
import { loadIntel, type IntelOptions } from '../../src/intel/cache.ts';
import { enrichCve } from '../../src/intel/enrich.ts';
import { fakeFetch, type Call, type Reply } from '../helpers/fake-fetch.ts';

const KEV_A = 'https://kev-a.test/kev.json';
const KEV_B = 'https://kev-b.test/kev.json';
const EPSS = 'https://epss.test';
const kevBytes = readFileSync(new URL('../fixtures/intel/kev-sample.json', import.meta.url));
const epssGz = (date: string, rows: string[]): Uint8Array =>
  gzipSync(
    [`#model_version:v1,score_date:${date}T12:00:00Z`, 'cve,epss,percentile', ...rows, ''].join('\n'),
  );
const CURRENT = epssGz('2026-12-20', ['CVE-2021-44228,0.9,0.99', 'CVE-2021-23337,0.2,0.97']);
const PAST = epssGz('2026-11-20', ['CVE-2021-44228,0.95,0.99', 'CVE-2021-23337,0.1,0.9']);
const PAST_DAY_BEFORE = epssGz('2026-11-19', ['CVE-2021-23337,0.05,0.8']);

const T0 = new Date('2026-12-20T13:00:00Z');
const at = (hours: number) => () => new Date(T0.getTime() + hours * 3_600_000);
const CVES = new Set(['CVE-2021-44228', 'CVE-2021-23337']);

/** A healthy feed server; `override` can replace the reply for any URL. */
function feeds(override: (call: Call) => Reply | undefined = () => undefined) {
  return fakeFetch((call) => {
    const special = override(call);
    if (special) return special;
    if (call.url === KEV_A || call.url === KEV_B) return { bytes: kevBytes };
    if (call.url === `${EPSS}/epss_scores-current.csv.gz`) return { bytes: CURRENT };
    if (call.url === `${EPSS}/epss_scores-2026-11-20.csv.gz`) return { bytes: PAST };
    return { status: 404 };
  });
}
const down = () => fakeFetch(() => new TypeError('fetch failed'));

const dirs: string[] = [];
async function cacheDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-test-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const dir of dirs) await rm(dir, { recursive: true, force: true });
});

function opts(dir: string, fetch: typeof globalThis.fetch, extra: Partial<IntelOptions> = {}) {
  return {
    cacheDir: dir,
    kevUrls: [KEV_A, KEV_B],
    epssBaseUrl: EPSS,
    now: () => T0,
    http: { fetch, attempts: 1, backoffMs: 0 },
    ...extra,
  } satisfies IntelOptions;
}

/** A cache filled by one healthy online run at T0. */
async function warmCache(): Promise<string> {
  const dir = await cacheDir();
  await loadIntel(CVES, opts(dir, feeds().fetch));
  return dir;
}

describe('loadIntel', () => {
  it('downloads everything on a cold start and computes the trend', async () => {
    const dir = await cacheDir();
    const { fetch, calls } = feeds();
    const intel = await loadIntel(CVES, opts(dir, fetch));

    assert.deepEqual(calls.map((c) => c.url).sort(), [
      `${EPSS}/epss_scores-2026-11-20.csv.gz`,
      `${EPSS}/epss_scores-current.csv.gz`,
      KEV_A,
    ]);
    for (const f of ['kev.json', 'epss-current.csv.gz', 'epss-past.csv.gz', 'meta.json']) {
      assert.ok(existsSync(join(dir, f)), f);
    }
    assert.deepEqual(intel.warnings, []);
    assert.deepEqual(intel.downloaded, { kev: true, epss: true });
    assert.equal(intel.fetchedAt.kev, T0.toISOString());
    assert.equal(intel.epss.scoreDate, '2026-12-20');
    assert.equal(intel.epssPast?.scoreDate, '2026-11-20');

    assert.deepEqual(enrichCve('CVE-2021-23337', intel), {
      cve: 'CVE-2021-23337',
      epss: { epss: 0.2, percentile: 0.97 },
      epssDelta30d: 0.1,
    });
    const log4j = enrichCve('CVE-2021-44228', intel);
    assert.equal(log4j.kev?.knownRansomware, true);
    assert.equal(log4j.epssDelta30d, -0.05);
    assert.deepEqual(enrichCve('CVE-2000-0001', intel), { cve: 'CVE-2000-0001' });
  });

  it('serves a fresh cache without any network call', async () => {
    const dir = await warmCache();
    const { fetch, calls } = down();
    const intel = await loadIntel(CVES, opts(dir, fetch, { now: at(23) }));
    assert.equal(calls.length, 0);
    assert.deepEqual(intel.downloaded, { kev: false, epss: false });
    assert.deepEqual(intel.warnings, []);
    assert.ok(intel.kev.entries.has('CVE-2021-44228'));
  });

  it('re-downloads with force even when the cache is fresh', async () => {
    const dir = await warmCache();
    const { fetch, calls } = feeds();
    await loadIntel(CVES, opts(dir, fetch, { now: at(1), force: true }));
    assert.equal(calls.length, 3);
  });

  it('re-downloads a file missing from a fresh cache', async () => {
    const dir = await warmCache();
    await rm(join(dir, 'kev.json'));
    const { fetch, calls } = feeds();
    await loadIntel(CVES, opts(dir, fetch, { now: at(1) }));
    assert.deepEqual(
      calls.map((c) => c.url),
      [KEV_A],
    );
  });

  describe('offline', () => {
    it('reads the cache and never calls the network', async () => {
      const dir = await warmCache();
      const { fetch, calls } = down();
      const intel = await loadIntel(CVES, opts(dir, fetch, { offline: true, now: at(1) }));
      assert.equal(calls.length, 0);
      assert.equal(intel.epssPast?.scoreDate, '2026-11-20');
    });

    it('warns about a stale cache but still uses it', async () => {
      const dir = await warmCache();
      const intel = await loadIntel(CVES, opts(dir, down().fetch, { offline: true, now: at(48) }));
      assert.equal(intel.warnings.filter((w) => w.includes('older than the max age')).length, 2);
    });

    it('fails with InputError when there is no cache', async () => {
      const dir = await cacheDir();
      await assert.rejects(
        loadIntel(CVES, opts(dir, down().fetch, { offline: true })),
        (err: Error) => err instanceof InputError && err.message.includes('deepwatch update'),
      );
    });
  });

  describe('failures', () => {
    it('falls back to a stale cache when the network is down', async () => {
      const dir = await warmCache();
      const intel = await loadIntel(CVES, opts(dir, down().fetch, { now: at(48) }));
      assert.equal(intel.warnings.filter((w) => w.includes('download failed')).length, 2);
      assert.deepEqual(intel.downloaded, { kev: false, epss: false });
      assert.equal(intel.fetchedAt.kev, T0.toISOString());
      assert.ok(intel.kev.entries.size > 0);
    });

    it('fails with ServiceError when the network is down and there is no cache', async () => {
      const dir = await cacheDir();
      await assert.rejects(loadIntel(CVES, opts(dir, down().fetch)), ServiceError);
    });

    it('uses the KEV mirror when the primary source fails', async () => {
      const dir = await cacheDir();
      const { fetch, calls } = feeds((c) => (c.url === KEV_A ? { status: 503 } : undefined));
      const intel = await loadIntel(CVES, opts(dir, fetch));
      assert.ok(calls.some((c) => c.url === KEV_B));
      assert.equal(intel.kev.version, '2026.12.18');
    });

    it('keeps the old cache when a download is not valid data', async () => {
      const dir = await warmCache();
      const before = await readFile(join(dir, 'kev.json'));
      const { fetch } = feeds((c) => (c.url.includes('kev') ? { raw: '<html>maintenance</html>' } : undefined));
      const intel = await loadIntel(CVES, opts(dir, fetch, { now: at(48) }));
      assert.deepEqual(await readFile(join(dir, 'kev.json')), before);
      assert.ok(intel.warnings.some((w) => w.startsWith('KEV download failed')));
    });

    it('treats a corrupt meta.json as stale', async () => {
      const dir = await warmCache();
      await writeFile(join(dir, 'meta.json'), '{oops');
      const { fetch, calls } = feeds();
      const intel = await loadIntel(CVES, opts(dir, fetch, { now: at(1) }));
      assert.equal(calls.length, 3);
      assert.ok(intel.warnings.some((w) => w.includes('meta.json is corrupt')));
    });
  });

  describe('EPSS past scores', () => {
    it('steps back a day when the target date is missing', async () => {
      const dir = await cacheDir();
      const { fetch } = feeds((c) =>
        c.url.endsWith('2026-11-20.csv.gz')
          ? { status: 404 }
          : c.url.endsWith('2026-11-19.csv.gz')
            ? { bytes: PAST_DAY_BEFORE }
            : undefined,
      );
      const intel = await loadIntel(CVES, opts(dir, fetch));
      assert.equal(intel.epssPast?.scoreDate, '2026-11-19');
      assert.equal(enrichCve('CVE-2021-23337', intel).epssDelta30d, 0.15);
      assert.equal(enrichCve('CVE-2021-44228', intel).epssDelta30d, undefined);
    });

    it('drops the trend, and the old past file, when no past scores can be found', async () => {
      const dir = await warmCache();
      const { fetch } = feeds((c) => (c.url.includes('2026-11-') ? { status: 404 } : undefined));
      const intel = await loadIntel(CVES, opts(dir, fetch, { now: at(48) }));
      assert.equal(intel.epssPast, undefined);
      assert.equal(existsSync(join(dir, 'epss-past.csv.gz')), false);
      assert.ok(intel.warnings.some((w) => w.includes('trend unavailable')));
    });
  });
});
