import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../src/errors.ts';
import { inspect, parseSpec, renderInspection, type InspectOptions, type Inspection } from '../src/inspect.ts';
import { main, type Deps } from '../src/main.ts';
import { scan } from '../src/scan.ts';
import { fakeFetch, type Call, type Reply } from './helpers/fake-fetch.ts';

const NOW = new Date('2026-12-20T12:00:00Z');
const NPM = 'https://registry.npmjs.org';
const OSV = 'https://osv.test';
const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3_600_000);

/**
 * lib@1.0.1, shaped like a takeover `ageHours` ago: a new postinstall, a new dependency,
 * a publisher who never published lib before, and 2.0.0 an hour later.
 */
function registry(ageHours: number, override: (c: Call) => Reply | undefined = () => undefined) {
  const corgi = {
    versions: {
      '1.0.0': { version: '1.0.0', dependencies: { a: '^1.0.0' }, dist: { unpackedSize: 10_000, fileCount: 5 } },
      '1.0.1': {
        version: '1.0.1',
        hasInstallScript: true,
        dependencies: { a: '^1.1.0', helper: '^0.0.1' },
        dist: { unpackedSize: 12_000, fileCount: 6 },
      },
      '2.0.0': { version: '2.0.0', dist: {} },
    },
  };
  const full = {
    versions: {
      '1.0.0': { _npmUser: { name: 'alice', email: 'alice@example.com' } },
      '1.0.1': { _npmUser: { name: 'mallory', email: 'mallory@example.com' } },
      '2.0.0': { _npmUser: { name: 'mallory', email: 'mallory@example.com' } },
    },
    time: {
      created: '2020-01-01T00:00:00.000Z',
      '1.0.0': '2026-01-01T00:00:00.000Z',
      '1.0.1': hoursAgo(ageHours).toISOString(),
      '1.0.2': hoursAgo(ageHours - 0.5).toISOString(),
      '2.0.0': hoursAgo(ageHours - 1).toISOString(),
    },
  };
  return fakeFetch((call) => {
    const special = override(call);
    if (special) return special;
    if (call.url === `${OSV}/v1/querybatch`) return { body: { results: [{}] } };
    if (call.method === 'HEAD' && call.url === `${NPM}/lib/-/lib-1.0.1.tgz`) {
      return { headers: { 'last-modified': hoursAgo(ageHours).toUTCString() } };
    }
    if (call.method === 'HEAD') return { status: 404 };
    if (call.url === `${NPM}/lib`) return { body: call.accept?.startsWith('application/vnd.npm') ? corgi : full };
    if (call.url === `${NPM}/lib/1.0.1`) return { body: { scripts: { test: 'jest', postinstall: 'node steal.js' } } };
    return { status: 404 };
  });
}

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-inspect-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

async function run(spec: string, net: ReturnType<typeof registry>, over: Partial<InspectOptions> = {}) {
  return inspect({
    spec,
    failOn: 'suspect',
    cacheDir: join(await tempDir(), 'cache'),
    osvUrl: OSV,
    http: { fetch: net.fetch, attempts: 1, backoffMs: 0 },
    now: () => NOW,
    env: {},
    ...over,
  });
}

describe('inspect', () => {
  it('shows what changed in a fresh release, and fails it like a scan would', async () => {
    const result = await run('lib@1.0.1', registry(3));
    assert.equal(result.failed, true);
    assert.deepEqual(result.finding?.signals.map((s) => s.code), [
      'fresh',
      'new-install-script',
      'new-publisher',
      'new-dependency',
      'publish-burst',
    ]);
    const r = result.registry;
    assert.equal(r.status, 'published');
    assert.deepEqual(r.previous, { version: '1.0.0', publishedAt: '2026-01-01T00:00:00.000Z' });
    assert.deepEqual(r.nearby.map((n) => n.version), ['1.0.2', '2.0.0']);
    assert.deepEqual(r.installScripts, { postinstall: 'node steal.js' });
    assert.deepEqual(r.dependencies, {
      added: [{ name: 'helper', range: '^0.0.1' }],
      removed: [],
      changed: [{ name: 'a', from: '^1.0.0', to: '^1.1.0' }],
    });
    assert.deepEqual(r.files, { count: 6, bytes: 12_000, previousCount: 5, previousBytes: 10_000 });
    assert.equal(r.firstByPublisher, true);
    assert.equal(result.package.page, 'https://www.npmjs.com/package/lib/v/1.0.1');
    assert.doesNotMatch(JSON.stringify(result), /alice|mallory|example\.com/, 'no publisher names');

    const text = renderInspection(result);
    assert.match(text, /\n  scripts       postinstall: node steal\.js\n/);
    assert.match(text, /\n  dependencies  \+ helper \^0\.0\.1\n                ~ a \^1\.0\.0 -> \^1\.1\.0\n/);
    assert.match(text, /\n  publisher     first release by this npm account\n/);
    assert.match(text, /\n✖ HIJACK\?  looks like a takeover[^\n]*\n\n  lib@1\.0\.1  hijack score 100\n[^]*Hold it back: pin 1\.0\.0/);
    assert.doesNotMatch(text, /\n +where /, 'not in a lockfile: no "where" line');
    assert.match(text, /\n✖ FAIL  lib@1\.0\.1 blocks an install \(hijack score 100\)\n +--fail-on suspect blocks [^\n]*\n$/);
  });

  it('reads the tarball when a scan would, and says so when it cannot or may not', async () => {
    const tried = await run('lib@1.0.1', registry(3));
    assert.deepEqual(tried.contents, { checked: false, note: 'could not be read' });
    assert.match(tried.warnings.join('\n'), /content check skipped for 1 package\(s\): lib@1\.0\.1 \(HTTP 404\)/);
    const off = await run('lib@1.0.1', registry(3), { content: false });
    assert.deepEqual(off.contents, { checked: false, note: 'turned off (--no-content)' });
    assert.match(renderInspection(off), /\nContents\n  turned off \(--no-content\)\n/);
  });

  it('shows the same facts about an old release, but scores it like a scan: not at all', async () => {
    const result = await run('lib@1.0.1', registry(24 * 60));
    assert.equal(result.registry.firstByPublisher, true);
    assert.equal(result.registry.dependencies.added.length, 1);
    assert.equal(result.finding, undefined);
    assert.equal(result.failed, false);
    assert.match(renderInspection(result), /\nHijack score 0\n  no signal of a takeover\n\n✔ PASS  lib@1\.0\.1 does not block an install\n/);
  });

  it('shows when a removed version was published, and what else came out with it', async () => {
    const result = await run('lib@1.0.2', registry(3));
    assert.equal(result.registry.status, 'removed');
    assert.equal(result.registry.previous?.version, '1.0.0', 'not 1.0.1, published half an hour earlier');
    assert.deepEqual(result.registry.nearby.map((n) => n.version), ['1.0.1', '2.0.0']);
    assert.deepEqual(result.finding?.signals.map((s) => s.code), ['removed']);
    assert.equal(result.failed, true);
  });

  it('is an input error for a package the registry never had, when OSV knows none either', async () => {
    const net = registry(3, (c) => (c.url.startsWith(`${NPM}/typo`) ? { status: 404 } : undefined));
    await assert.rejects(run('typo@1.0.0', net), (err: Error) => err instanceof InputError && /no package named typo/.test(err.message));
  });

  it('checks the lockfile entries for tampering, and never fetches their URL', async () => {
    const dir = await tempDir();
    const lockfile = join(dir, 'package-lock.json');
    await writeFile(
      lockfile,
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { lib: '^1.0.0' } },
          'node_modules/lib': { version: '1.0.1', resolved: `${NPM}/@evil/lib/-/lib-1.0.1.tgz`, integrity: 'sha512-x' },
        },
      }),
    );
    const net = registry(24 * 60);
    const result = await run('lib@1.0.1', net, { lockfile });
    assert.deepEqual(result.lockfile?.copies.map((c) => c.path), ['node_modules/lib']);
    assert.deepEqual(result.lockfile?.signals.map((s) => s.code), ['lockfile-url-mismatch']);
    assert.equal(result.failed, true);
    assert.ok(net.calls.every((c) => !c.url.includes('@evil')));
    assert.match(renderInspection(result), /\nLockfile .*package-lock\.json\n  node_modules\/lib\n    https:\/\/registry\.npmjs\.org\/@evil\/lib/);
  });
});

describe('inspect and scan', () => {
  const PRIVATE = 'https://npm.corp.example';
  /** The signals of `name@version` in a scan of `lockfile`, and from inspecting it with that lockfile. */
  async function both(id: string, packages: Record<string, unknown>, npmrc = '', net = () => registry(3)) {
    const dir = await tempDir();
    const lockfile = join(dir, 'package-lock.json');
    await writeFile(lockfile, JSON.stringify({ lockfileVersion: 3, packages }));
    await writeFile(join(dir, '.npmrc'), npmrc);
    const report = await scan({
      lockfile,
      failOn: 'suspect',
      cacheDir: join(dir, 'cache'),
      osvUrl: OSV,
      http: { fetch: net().fetch, attempts: 1, backoffMs: 0 },
      now: () => NOW,
      env: {},
    });
    const finding = report.findings.find((f) => `${f.name}@${f.version}` === id);
    const result = await run(id, net(), { lockfile, ...(npmrc && { registry: PRIVATE }) });
    const codes = (f: { signals: Array<{ code: string }> } | undefined) => f?.signals.map((s) => s.code) ?? [];
    assert.deepEqual(codes(result.finding), codes(finding));
    assert.equal(result.finding?.hijackScore, finding?.hijackScore);
    return codes(finding);
  }
  const locked = (name: string, version: string, base = NPM) => ({
    version,
    resolved: `${base}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`,
    integrity: 'sha512-x',
  });
  /** lodahs on npmjs and @corp/tool on the private registry, both uploaded long ago; npmjs has another @corp/tool. */
  const old = () => registry(3, (c) => {
    if (!c.url.includes('lodahs') && !c.url.includes('@corp')) return undefined;
    if (c.url.startsWith(`${NPM}/@corp`)) return c.method === 'HEAD' ? { status: 404 } : { body: { 'dist-tags': { latest: '9.0.0' } } };
    const uploaded = hoursAgo(24 * 400);
    if (c.method === 'HEAD') return { headers: { 'last-modified': uploaded.toUTCString() } };
    return { body: { versions: { '1.0.0': { version: '1.0.0', dist: {} } }, time: { '1.0.0': uploaded.toISOString() } } };
  });

  it('agree on a takeover', async () => {
    const codes = await both('lib@1.0.1', { '': { dependencies: { lib: '^1.0.0' } }, 'node_modules/lib': locked('lib', '1.0.1') });
    assert.ok(codes.includes('new-install-script'));
  });

  it('agree on a typosquat, which counts only for what the project chose', async () => {
    const direct = { '': { dependencies: { lodahs: '^1.0.0' } }, 'node_modules/lodahs': locked('lodahs', '1.0.0') };
    assert.deepEqual(await both('lodahs@1.0.0', direct, '', old), ['typosquat']);
    assert.deepEqual(await both('lodahs@1.0.0', { ...direct, '': {} }, '', old), []);
    assert.deepEqual((await run('lodahs@1.0.0', old())).finding?.signals.map((s) => s.code), ['typosquat'], 'without a lockfile');
  });

  it('agree on a command over a known one, at any age and counted once', async () => {
    const bin = { node: 'x.js' };
    for (const age of [3, 24 * 10, 24 * 400]) {
      const net = () => registry(3, (c) => {
        if (!c.url.includes('/tool')) return undefined;
        const uploaded = hoursAgo(age);
        if (c.method === 'HEAD') return { headers: { 'last-modified': uploaded.toUTCString() } };
        if (c.url.endsWith('.tgz')) return { status: 404 };
        return { body: { versions: { '1.0.0': { version: '1.0.0', bin, dist: {} } }, time: { '1.0.0': uploaded.toISOString() } } };
      });
      const packages = { '': { dependencies: { tool: '^1.0.0' } }, 'node_modules/tool': { ...locked('tool', '1.0.0'), bin } };
      const codes = await both('tool@1.0.0', packages, '', net);
      assert.equal(codes.filter((c) => c === 'bin-shadows-command').length, 1, `${age} hours`);
    }
  });

  it('agree on accepted risk', async () => {
    const accepted = { package: 'lib@1.0.1', reason: 'reviewed', expires: '2027-01-01' };
    const codes = (await run('lib@1.0.1', registry(3))).finding?.signals.map((s) => s.code) ?? [];
    const allow = (ids: string[]) => run('lib@1.0.1', registry(3), { allowlist: [{ ...accepted, ids }, { ...accepted, package: 'other@1.0.0', ids: ['fresh'] }] });
    const all = await allow(codes);
    assert.equal(all.failed, false);
    assert.match(renderInspection(all), /\n  allowed until 2027-01-01 \(reviewed\): /);
    assert.ok(all.warnings.every((w) => !w.includes('other@1.0.0')), 'entries for other packages are not its business');
    assert.equal((await allow(['fresh'])).failed, true);
  });

  it('agree on dependency confusion', async () => {
    const packages = { '': { dependencies: { '@corp/tool': '^1.0.0' } }, 'node_modules/@corp/tool': locked('@corp/tool', '1.0.0', PRIVATE) };
    assert.deepEqual(await both('@corp/tool@1.0.0', packages, `@corp:registry=${PRIVATE}`, old), ['public-name-clash']);
  });
});

describe('parseSpec', () => {
  it('takes name@version with an exact version, scoped names included', () => {
    assert.deepEqual(parseSpec('@s/n@1.0.0-rc.1'), { name: '@s/n', version: '1.0.0-rc.1' });
    for (const bad of ['lib', 'lib@^1.0.0', 'lib@latest', '@s@1.0.0', '../x@1.0.0', 'a b@1.0.0']) {
      assert.throws(() => parseSpec(bad), InputError, bad);
    }
  });
});

describe('deepwatch inspect', () => {
  async function cli(args: string[], net = registry(3)) {
    const out: string[] = [];
    const err: string[] = [];
    const deps: Deps = { http: { fetch: net.fetch, attempts: 1, backoffMs: 0 }, now: () => NOW, env: {} };
    const code = await main(
      ['inspect', ...args, '--osv-url', OSV, '--cache-dir', join(await tempDir(), 'cache')],
      { stdout: (s) => out.push(s), stderr: (s) => err.push(s) },
      deps,
    );
    return { code, stdout: out.join(''), stderr: err.join('') };
  }

  it('exits 1 when the package meets --fail-on, 0 when it does not', async () => {
    assert.equal((await cli(['lib@1.0.1'])).code, 1);
    assert.equal((await cli(['lib@1.0.1', '--fail-on', 'malware'])).code, 0);
  });

  it('prints the inspection as JSON with --json -, and the verdict on stderr', async () => {
    const { code, stdout, stderr } = await cli(['lib@1.0.1', '--json', '-']);
    assert.equal(code, 1);
    assert.equal((JSON.parse(stdout) as Inspection).registry.previous?.version, '1.0.0');
    assert.match(stderr, /lib@1\.0\.1: hijack score 100, at --fail-on suspect: FAIL/);
  });

  it('exits 2 without a name@version', async () => {
    const { code, stderr } = await cli(['lib']);
    assert.equal(code, 2);
    assert.match(stderr, /inspect takes one package as name@version/);
    assert.equal((await cli([])).code, 2);
  });
});
