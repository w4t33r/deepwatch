import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import type { Entry } from '../../src/lockfile/collect.ts';
import { parseLockfile } from '../../src/lockfile/index.ts';
import { readNpmLockfile } from '../../src/lockfile/npm.ts';
import {
  allowedRegistries,
  DEFAULT_REGISTRIES,
  lockfileSignals,
  manifestSpecs,
  namesPackage,
  npmrcRegistries,
} from '../../src/lockfile/tamper.ts';

const NPM = 'https://registry.npmjs.org';

const entry = (over: Partial<Entry> = {}): Entry => ({
  name: 'lodash',
  version: '4.17.21',
  source: 'registry',
  path: 'node_modules/lodash',
  resolved: `${NPM}/lodash/-/lodash-4.17.21.tgz`,
  integrity: 'sha512-AAAA',
  dev: false,
  optional: false,
  ...over,
});

/** Signals as `id -> ["code +points"]`, for short assertions. */
function signals(entries: Entry[], specs: string[] = [], registries: readonly string[] = DEFAULT_REGISTRIES) {
  return Object.fromEntries(
    [...lockfileSignals(entries, new Set(specs), registries)].map(([id, list]) => [
      id,
      list.map((s) => `${s.code} +${s.points}`),
    ]),
  );
}

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-tamper-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

describe('lockfileSignals', () => {
  it('passes standard npmjs and yarnpkg URLs', () => {
    const entries = [
      entry(),
      entry({ name: '@types/node', version: '24.0.0', resolved: `${NPM}/@types/node/-/node-24.0.0.tgz` }),
      entry({ name: 'ms', version: '2.0.0', resolved: 'https://registry.yarnpkg.com/ms/-/ms-2.0.0.tgz#9cd13c03' }),
      entry({ name: 'debug', version: '4.3.4', resolved: undefined }), // npm may omit registry URLs
    ];
    assert.deepEqual(signals(entries), {});
  });

  it('flags a URL for another package or version on npmjs', () => {
    // A package published as @evil/lodash, installed under the name lodash.
    const impostor = entry({ resolved: `${NPM}/@evil/lodash/-/lodash-4.17.21.tgz` });
    assert.deepEqual(signals([impostor]), { 'lodash@4.17.21': ['lockfile-url-mismatch +60'] });
    const older = entry({ resolved: `${NPM}/lodash/-/lodash-4.17.20.tgz` });
    assert.deepEqual(signals([older]), { 'lodash@4.17.21': ['lockfile-url-mismatch +60'] });
    const text = lockfileSignals([impostor], new Set(), DEFAULT_REGISTRIES).get('lodash@4.17.21')?.[0]?.text;
    assert.equal(text, 'lockfile URL is for another package or version: registry.npmjs.org/@evil/lodash/-/lodash-4.17.21.tgz');
  });

  it('flags a registry-shaped URL on a host that is not a configured registry', () => {
    const foreign = entry({ resolved: 'https://evil.example/lodash/-/lodash-4.17.21.tgz' });
    assert.deepEqual(signals([foreign]), { 'lodash@4.17.21': ['lockfile-foreign-host +60'] });
    assert.deepEqual(signals([foreign], [], [...DEFAULT_REGISTRIES, 'https://evil.example']), {});
  });

  it('flags a plain URL that the project did not ask for, and not one it did', () => {
    const remote = entry({ source: 'remote', resolved: 'https://cdn.example/x/lodash.tgz' });
    assert.deepEqual(signals([remote]), { 'lodash@4.17.21': ['lockfile-undeclared-url +60'] });
    assert.deepEqual(signals([remote], ['https://cdn.example/x/lodash.tgz']), {});
    // The same URL with another fragment or query is still the one asked for.
    assert.deepEqual(signals([remote], ['https://cdn.example/x/lodash.tgz#sha']), {});
  });

  it('flags plain http, unless the registry itself is configured over http', () => {
    const http = entry({ resolved: 'http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz' });
    assert.deepEqual(signals([http]), { 'lodash@4.17.21': ['lockfile-http +30'] });
    const internal = entry({ resolved: 'http://npm.internal/lodash/-/lodash-4.17.21.tgz' });
    assert.deepEqual(signals([internal], [], [...DEFAULT_REGISTRIES, 'http://npm.internal/']), {});
  });

  it('lists the URL problem first', () => {
    const entries = [entry({ name: 'a', version: '1.0.0', resolved: undefined }), entry({ integrity: undefined, resolved: 'http://evil.example/lodash/-/lodash-4.17.21.tgz' })];
    assert.deepEqual(signals(entries)['lodash@4.17.21'], [
      'lockfile-foreign-host +60',
      'lockfile-http +30',
      'lockfile-no-integrity +20',
    ]);
  });

  it('flags a missing integrity only in a lockfile that records them, and not for bundled copies', () => {
    const bare = entry({ name: 'bare', version: '1.0.0', resolved: `${NPM}/bare/-/bare-1.0.0.tgz`, integrity: undefined });
    assert.deepEqual(signals([entry(), bare]), { 'bare@1.0.0': ['lockfile-no-integrity +20'] });
    assert.deepEqual(signals([bare]), {}, 'an old lockfile with no hashes at all');
    assert.deepEqual(signals([entry(), { ...bare, bundled: true }]), {});
  });

  it('checks every copy, not only the first one', () => {
    const clean = entry();
    const tampered = entry({ path: 'node_modules/a/node_modules/lodash', resolved: `${NPM}/@evil/lodash/-/lodash-4.17.21.tgz` });
    assert.deepEqual(signals([clean, tampered]), { 'lodash@4.17.21': ['lockfile-url-mismatch +60'] });
  });

  it('leaves git and local packages alone', () => {
    const git = entry({ source: 'git', resolved: 'git+ssh://git@github.com/a/b.git#0123', integrity: undefined });
    const file = entry({ source: 'file', resolved: 'file:../b', integrity: undefined });
    assert.deepEqual(signals([entry(), git, file]), {});
  });

  it('finds nothing in the fixture lockfiles of every format', () => {
    const fixture = (path: string) =>
      readFileSync(fileURLToPath(new URL(`../fixtures/lockfiles/${path}`, import.meta.url)), 'utf8');
    for (const [name, file] of [
      ['package-lock.json', 'npm-package-lock.json'],
      ['pnpm-lock.yaml', 'pnpm-v9.yaml'],
      ['pnpm-lock.yaml', 'pnpm-v6.yaml'],
      ['yarn.lock', 'yarn-v1.lock'],
      ['yarn.lock', 'yarn-berry.lock'],
      ['bun.lock', 'bun.lock'],
    ] as const) {
      const parsed = parseLockfile(name, fixture(file));
      assert.equal(parsed.entries.length, 40, file);
      assert.deepEqual([...lockfileSignals(parsed.entries, parsed.specs, DEFAULT_REGISTRIES)], [], file);
    }
  });
});

describe('npm lockfile specs', () => {
  const lock = (packages: Record<string, unknown>) =>
    JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app', ...packages[''] as object }, ...packages } });

  it('trusts URLs the project asks for, not ones a dependency entry claims', () => {
    const text = lock({
      '': { dependencies: { direct: 'https://cdn.example/direct.tgz', a: '^1.0.0' } },
      'node_modules/direct': { version: '1.0.0', resolved: 'https://cdn.example/direct.tgz', integrity: 'sha512-a' },
      // Whoever edits the lockfile can write this spec too; npm ci never checks it.
      'node_modules/a': { version: '1.0.0', resolved: `${NPM}/a/-/a-1.0.0.tgz`, integrity: 'sha512-b', dependencies: { evil: 'https://evil.example/e.tgz' } },
      'node_modules/evil': { version: '1.0.0', resolved: 'https://evil.example/e.tgz', integrity: 'sha512-c' },
      'node_modules/a/node_modules/inner': { version: '2.0.0', inBundle: true },
    });
    const data = readNpmLockfile(text);
    assert.deepEqual([...data.specs].sort(), ['^1.0.0', 'https://cdn.example/direct.tgz']);
    assert.equal(data.entries.find((e) => e.name === 'inner')?.bundled, true);
    assert.deepEqual(Object.keys(signals(data.entries, [...data.specs])), ['evil@1.0.0']);
  });
});

describe('namesPackage', () => {
  it('needs the exact standard path on npmjs', () => {
    assert.equal(namesPackage('lodash/-/lodash-4.17.21.tgz', 'lodash', '4.17.21', true), true);
    assert.equal(namesPackage('@s/n/-/n-1.0.0.tgz', '@s/n', '1.0.0', true), true);
    assert.equal(namesPackage('@s%2fn/-/n-1.0.0.tgz', '@s/n', '1.0.0', true), true);
    assert.equal(namesPackage('@s/n/-/@s/n-1.0.0.tgz', '@s/n', '1.0.0', true), true, 'Artifactory');
    assert.equal(namesPackage('download/@s/n/1.0.0/abc', '@s/n', '1.0.0', true), false);
  });

  it('accepts other shapes on other registries, as long as the name and version are there', () => {
    assert.equal(namesPackage('download/@s/n/1.0.0/abc', '@s/n', '1.0.0', false), true, 'GitHub Packages');
    assert.equal(namesPackage('download/@s/n/2.0.0/abc', '@s/n', '1.0.0', false), false);
    assert.equal(namesPackage('@evil/lodash/-/lodash-4.17.21.tgz', 'lodash', '4.17.21', false), false);
    assert.equal(namesPackage('other/-/other-1.0.0.tgz', 'lodash', '1.0.0', false), false);
  });
});

describe('npmrcRegistries', () => {
  it('reads registry and @scope:registry, expanding ${VAR} like npm', () => {
    const text = [
      '; a comment',
      '# another',
      'registry=https://npm.internal.example/',
      '@acme:registry = "https://npm.pkg.github.com"',
      '//npm.pkg.github.com/:_authToken=${TOKEN}',
      'registry=${MIRROR}/npm/',
      'registry=${MISSING}',
      'registry=${OPTIONAL?}',
    ].join('\n');
    assert.deepEqual(npmrcRegistries(text, { MIRROR: 'https://mirror.example' }), {
      urls: ['https://npm.internal.example/', 'https://npm.pkg.github.com', 'https://mirror.example/npm/'],
      problems: ['line 7: registry uses ${MISSING}, which is not set; ignored'],
      scopes: [{ scope: '@acme', url: 'https://npm.pkg.github.com' }],
    });
  });
});

describe('allowedRegistries', () => {
  it('adds the .npmrc next to the lockfile, the user config, the environment and --registry', async () => {
    const dir = await tempDir();
    await writeFile(join(dir, '.npmrc'), 'registry=https://project.example/npm\nregistry=not a url\n');
    const user = join(dir, 'user.npmrc');
    await writeFile(user, '@acme:registry=https://npm.pkg.github.com/\n');
    const got = await allowedRegistries(join(dir, 'package-lock.json'), ['https://flag.example'], {
      npm_config_registry: 'https://env.example/',
      npm_config_userconfig: user,
    });
    assert.deepEqual(got.registries, [
      ...DEFAULT_REGISTRIES,
      'https://flag.example/',
      'https://env.example/',
      'https://project.example/npm/',
      'https://npm.pkg.github.com/',
    ]);
    assert.deepEqual(got.warnings, [`${join(dir, '.npmrc')}: registry "not a url" is not an http(s) URL; ignored`]);
    assert.deepEqual(got.privateScopes, ['@acme']);
  });

  it('warns about an .npmrc it cannot read, and rejects a bad --registry', async () => {
    const dir = await tempDir();
    await mkdir(join(dir, '.npmrc'));
    const got = await allowedRegistries(join(dir, 'yarn.lock'), [], {});
    assert.deepEqual(got.registries, DEFAULT_REGISTRIES);
    assert.match(got.warnings[0] ?? '', /cannot read .*\.npmrc: .*its registries are not trusted/);
    await assert.rejects(allowedRegistries(join(dir, 'yarn.lock'), ['ftp://x'], {}), InputError);
  });
});

describe('manifestSpecs', () => {
  it('reads the dependency specs of the package.json next to the lockfile', async () => {
    const dir = await tempDir();
    const warnings: string[] = [];
    assert.deepEqual(await manifestSpecs(join(dir, 'yarn.lock'), warnings), [], 'no package.json');
    await writeFile(
      join(dir, 'package.json'),
      JSON.stringify({ dependencies: { a: '^1.0.0' }, devDependencies: { b: 'https://cdn.example/b.tgz' } }),
    );
    assert.deepEqual(await manifestSpecs(join(dir, 'yarn.lock'), warnings), ['^1.0.0', 'https://cdn.example/b.tgz']);
    await writeFile(join(dir, 'package.json'), '{ broken');
    assert.deepEqual(await manifestSpecs(join(dir, 'yarn.lock'), warnings), []);
    assert.equal(warnings.length, 1);
  });
});
