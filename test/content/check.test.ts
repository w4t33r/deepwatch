import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { checkContents, integrityMismatch, type ContentTarget } from '../../src/content/check.ts';
import { scan } from '../../src/scan.ts';
import type { LockedPackage } from '../../src/types.ts';
import { fakeFetch, type Call, type Reply } from '../helpers/fake-fetch.ts';
import { tgz } from '../helpers/tarball.ts';

const NPM = 'https://registry.npmjs.org';
const NOW = new Date('2026-12-20T12:00:00Z');
const sri = (bytes: Uint8Array) => `sha512-${createHash('sha512').update(bytes).digest('base64')}`;

const manifest = (postinstall: string) => JSON.stringify({ name: 'lib', scripts: { postinstall } });
const OLD = tgz({ 'package.json': manifest('node i.js'), 'i.js': `require('fs')` });
const NEW = tgz({ 'package.json': manifest('node i.js'), 'i.js': `require('fs').readFileSync(home + '/.npmrc')` });

const pkg = (name: string, version: string, integrity?: string): LockedPackage => ({
  name,
  version,
  source: 'registry',
  paths: [`node_modules/${name}`],
  dev: false,
  optional: false,
  hasInstallScript: true,
  resolved: `${NPM}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`,
  ...(integrity && { integrity }),
});
const target = (p: LockedPackage): ContentTarget => ({
  pkg: p,
  tarball: p.resolved as string,
  facts: {
    current: { version: p.version, hasInstallScript: true, provenance: false },
    previous: { version: '1.0.0', hasInstallScript: true, provenance: false },
  },
});

function tarballs(override: (c: Call) => Reply | undefined = () => undefined) {
  return fakeFetch((call) => {
    const special = override(call);
    if (special) return special;
    if (call.url === `${NPM}/lib/-/lib-1.0.0.tgz`) return { bytes: OLD };
    if (call.url === `${NPM}/lib/-/lib-1.0.1.tgz`) return { bytes: NEW };
    return { status: 404 };
  });
}

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-content-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});
const http = (fetch: typeof globalThis.fetch) => ({ fetch, attempts: 1, backoffMs: 0 });

describe('checkContents', () => {
  it('compares a version with the one before it, and caches the verdict', async () => {
    const cacheDir = await tempDir();
    const net = tarballs();
    const first = await checkContents([target(pkg('lib', '1.0.1', sri(NEW)))], { cacheDir, http: http(net.fetch) });
    assert.deepEqual(first.signals.get('lib@1.0.1')?.map((s) => s.code), ['install-capability-added']);
    assert.deepEqual(first.checked, ['lib@1.0.1']);
    assert.deepEqual(first.warnings, []);
    assert.deepEqual(net.calls.map((c) => c.url), [`${NPM}/lib/-/lib-1.0.1.tgz`, `${NPM}/lib/-/lib-1.0.0.tgz`]);

    const again = tarballs();
    const second = await checkContents([target(pkg('lib', '1.0.1', sri(NEW)))], { cacheDir, http: http(again.fetch) });
    assert.equal(again.calls.length, 0, 'served from the cache');
    assert.deepEqual(second.signals.get('lib@1.0.1')?.map((s) => s.code), ['install-capability-added']);
  });

  it('reports a tarball that does not match the lockfile integrity, and reads no further', async () => {
    const net = tarballs();
    const result = await checkContents([target(pkg('lib', '1.0.1', sri(OLD)))], { cacheDir: await tempDir(), http: http(net.fetch) });
    assert.deepEqual(result.signals.get('lib@1.0.1')?.map((s) => `${s.code} +${s.points}`), ['content-integrity-mismatch +60']);
    assert.equal(net.calls.length, 1);
  });

  it('warns instead of failing for a limit, a large tarball or a missing one', async () => {
    const cacheDir = await tempDir();
    const limited = await checkContents([target(pkg('lib', '1.0.1')), target(pkg('other', '2.0.0'))], {
      cacheDir,
      limit: 1,
      http: http(tarballs().fetch),
    });
    assert.match(limited.warnings.join('\n'), /limited to 1 packages; not checked: other@2\.0\.0/);
    assert.deepEqual(limited.checked, ['lib@1.0.1'], 'other@2.0.0 is not even downloaded');

    const big = await checkContents([target(pkg('lib', '1.0.1'))], { cacheDir: await tempDir(), maxBytes: 10, http: http(tarballs().fetch) });
    assert.match(big.warnings.join('\n'), /content check skipped for 1 package\(s\): lib@1\.0\.1 \(.*more than 10 bytes\)/);
    assert.deepEqual(big.checked, []);

    const gone = await checkContents([target(pkg('nope', '1.0.0'))], { cacheDir: await tempDir(), http: http(tarballs().fetch) });
    assert.match(gone.warnings.join('\n'), /nope@1\.0\.0 \(HTTP 404\)/);

    const down = tarballs((c) => (c.url.endsWith('.tgz') ? { status: 503 } : undefined));
    const flaky = await checkContents([target(pkg('lib', '1.0.1'))], { cacheDir: await tempDir(), http: http(down.fetch) });
    assert.match(flaky.warnings.join('\n'), /lib@1\.0\.1 \(HTTP 503\)/, 'a 5xx is a warning, not exit 2');
    const net = tarballs((c) => (c.url.endsWith('.tgz') ? new Error('socket hang up') : undefined));
    const cut = await checkContents([target(pkg('lib', '1.0.1'))], { cacheDir: await tempDir(), http: http(net.fetch) });
    assert.match(cut.warnings.join('\n'), /lib@1\.0\.1 \(download failed\)/);
  });
});

describe('install code that cannot be read', () => {
  it('is a warning, from the cache too', async () => {
    const cacheDir = await tempDir();
    const broken = tgz({ 'package.json': manifest('node gone.js') });
    const net = tarballs((c) => (c.url.endsWith('lib-1.0.1.tgz') ? { bytes: broken } : undefined));
    for (const calls of [2, 2]) {
      const r = await checkContents([target(pkg('lib', '1.0.1'))], { cacheDir, http: http(net.fetch) });
      assert.deepEqual(r.warnings, [
        'install code of 1 package(s) could not be read in full: lib@1.0.1 (postinstall runs gone.js, which is not in the package)',
      ]);
      assert.equal(net.calls.length, calls);
    }
  });
});

describe('integrityMismatch', () => {
  it('checks the strongest known hash, and skips formats it does not know', () => {
    const bytes = new Uint8Array([1, 2, 3]);
    assert.equal(integrityMismatch(bytes, sri(bytes)), undefined);
    assert.equal(integrityMismatch(bytes, `sha1-AAAA ${sri(bytes)}`), undefined, 'sha512 wins');
    assert.equal(integrityMismatch(bytes, sri(new Uint8Array([9]))), 'sha512');
    assert.equal(integrityMismatch(bytes, '10/abcdef'), undefined, 'a Yarn 2+ checksum');
    assert.equal(integrityMismatch(bytes, undefined), undefined);
  });
});

describe('scan with the content check', () => {
  async function lockfile(): Promise<string> {
    const dir = await tempDir();
    const lock = {
      name: 'app',
      lockfileVersion: 3,
      packages: {
        '': { name: 'app', dependencies: { lib: '^1.0.0' } },
        'node_modules/lib': {
          version: '1.0.1',
          resolved: `${NPM}/lib/-/lib-1.0.1.tgz`,
          integrity: sri(NEW),
          hasInstallScript: true,
        },
      },
    };
    await writeFile(join(dir, 'package-lock.json'), JSON.stringify(lock));
    return join(dir, 'package-lock.json');
  }
  const registry = () =>
    tarballs((call) => {
      if (call.url.endsWith('/v1/querybatch')) return { body: { results: [{}] } };
      if (call.method === 'HEAD') return { headers: { 'last-modified': new Date(NOW.getTime() - 5 * 86_400_000).toUTCString() } };
      if (call.url === `${NPM}/lib`) {
        return {
          body: {
            versions: {
              '1.0.0': { version: '1.0.0', hasInstallScript: true },
              '1.0.1': { version: '1.0.1', hasInstallScript: true },
            },
          },
        };
      }
      if (call.url === `${NPM}/lib/1.0.1`) return { body: { scripts: { postinstall: 'node i.js' } } };
      return undefined;
    });

  it('reads a recent version with an install script, and --no-content turns it off', async () => {
    const lock = await lockfile();
    const opts = { lockfile: lock, failOn: 'suspect' as const, osvUrl: 'https://osv.test', env: {}, now: () => NOW };
    const on = registry();
    const report = await scan({ ...opts, cacheDir: await tempDir(), http: http(on.fetch) });
    assert.equal(report.summary.contentChecked, 1);
    assert.deepEqual(report.findings[0]?.signals.map((s) => s.code), ['install-capability-added']);
    assert.equal(report.findings[0]?.failing, false, '40 alone does not fail suspect');

    const off = registry();
    const quiet = await scan({ ...opts, cacheDir: await tempDir(), content: false, http: http(off.fetch) });
    assert.equal(quiet.summary.contentChecked, 0);
    assert.equal(quiet.findings.length, 0);
    assert.ok(off.calls.every((c) => !c.url.endsWith('.tgz') || c.method === 'HEAD'), 'no tarball downloaded');
  });
});

describe('scan with the typosquat check', () => {
  it('flags a direct dependency named like a popular package, offline', async () => {
    const dir = await tempDir();
    const lock = {
      name: 'app',
      lockfileVersion: 3,
      packages: {
        '': { name: 'app', dependencies: { crossenv: '^6.1.1', 'cross-env': '^7.0.0' } },
        'node_modules/crossenv': { version: '6.1.1', resolved: `${NPM}/crossenv/-/crossenv-6.1.1.tgz`, integrity: 'sha512-AAAA' },
        'node_modules/cross-env': { version: '7.0.3', resolved: `${NPM}/cross-env/-/cross-env-7.0.3.tgz`, integrity: 'sha512-BBBB' },
      },
    };
    await writeFile(join(dir, 'package-lock.json'), JSON.stringify(lock));
    const net = fakeFetch((call) => {
      if (call.url.endsWith('/v1/querybatch')) return { body: { results: [{}, {}] } };
      if (call.method === 'HEAD') return { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };
      return { status: 404 };
    });
    const report = await scan({
      lockfile: join(dir, 'package-lock.json'),
      failOn: 'suspect',
      cacheDir: await tempDir(),
      osvUrl: 'https://osv.test',
      env: {},
      now: () => NOW,
      http: http(net.fetch),
    });
    assert.deepEqual(
      report.findings.map((f) => `${f.name}: ${f.signals.map((s) => `${s.code} ${s.text} +${s.points}`).join('; ')}`),
      ['crossenv: typosquat name looks like the popular cross-env (only separators differ) +25'],
    );
    assert.deepEqual(report.findings[0]?.introducedBy, ['crossenv@6.1.1'], 'a direct dependency lists itself');
    assert.equal(report.findings[0]?.introducedByCount, 1);
  });
});

