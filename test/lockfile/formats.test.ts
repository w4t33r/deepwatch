import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { parseBunLockfile } from '../../src/lockfile/bun.ts';
import { findLockfile, parseLockfile } from '../../src/lockfile/index.ts';
import { parseNpmLockfile } from '../../src/lockfile/npm.ts';
import { parsePnpmLockfile } from '../../src/lockfile/pnpm.ts';
import { parseYarnLockfile } from '../../src/lockfile/yarn.ts';
import type { LockedPackage } from '../../src/types.ts';

// One project (test/fixtures/lockfiles/package.json) locked by each package manager:
// aliases, a scoped package, a git dependency, an install script, platform-optional
// binaries, two versions of one package, dev and optional dependencies.
const fixture = (name: string) =>
  readFileSync(new URL(`../fixtures/lockfiles/${name}`, import.meta.url), 'utf8');

const npm = parseNpmLockfile(fixture('npm-package-lock.json'));
const formats: Array<[string, LockedPackage[]]> = [
  ['pnpm 9', parsePnpmLockfile(fixture('pnpm-v9.yaml'))],
  ['pnpm 8 (v6)', parsePnpmLockfile(fixture('pnpm-v6.yaml'))],
  ['yarn 1', parseYarnLockfile(fixture('yarn-v1.lock'))],
  ['yarn 4', parseYarnLockfile(fixture('yarn-berry.lock'))],
  ['bun', parseBunLockfile(fixture('bun.lock'))],
];

const ids = (pkgs: LockedPackage[], withFlags: boolean) =>
  pkgs.map((p) => {
    // Bun records a git dependency by its ref, not the version in its package.json.
    const version = p.source === 'git' ? '<git>' : p.version;
    const flags = withFlags ? `${p.dev ? ' dev' : ''}${p.optional ? ' optional' : ''}` : '';
    return `${p.name}@${version} ${p.source}${flags}`;
  });

describe('every lockfile format', () => {
  it('finds the same packages with the same sources as npm', () => {
    assert.equal(npm.length, 40);
    for (const [label, pkgs] of formats) assert.deepEqual(ids(pkgs, false), ids(npm, false), label);
  });

  it('derives the same dev and optional flags as npm where the format allows', () => {
    for (const [label, pkgs] of formats.filter(([l]) => !l.startsWith('yarn'))) {
      assert.deepEqual(ids(pkgs, true), ids(npm, true), label);
    }
  });

  it('keeps every package as prod and required for yarn, which does not record dev', () => {
    for (const [, pkgs] of formats.filter(([l]) => l.startsWith('yarn'))) {
      assert.ok(pkgs.every((p) => !p.dev && !p.optional));
    }
  });

  it('records the names of the project dependencies, aliases by their real name', () => {
    const want = ['@sindresorhus/is', 'chalk', 'debug', 'esbuild', 'is-number', 'is-odd', 'ms', 'semver', 'supports-color', 'uuid'];
    for (const [file, as] of [
      ['npm-package-lock.json', 'package-lock.json'],
      ['pnpm-v6.yaml', 'pnpm-lock.yaml'],
      ['pnpm-v9.yaml', 'pnpm-lock.yaml'],
      ['yarn-berry.lock', 'yarn.lock'],
      ['bun.lock', 'bun.lock'],
    ] as const) {
      assert.deepEqual([...parseLockfile(as, fixture(file)).directNames].sort(), want, file);
    }
    assert.deepEqual([...parseLockfile('yarn.lock', fixture('yarn-v1.lock')).directNames], [], 'Yarn 1 records none');
  });

  it('reports aliases under the real package name', () => {
    for (const [label, pkgs] of formats) {
      assert.ok(pkgs.some((p) => p.name === 'ms' && p.version === '2.0.0'), label);
      assert.ok(!pkgs.some((p) => p.name === 'my-ms'), label);
    }
  });
});

describe('parsePnpmLockfile', () => {
  it('skips workspace links and reads peer-suffixed snapshot keys', () => {
    const text = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      lib:',
      '        specifier: workspace:*',
      '        version: link:packages/lib',
      '      react-dom:',
      '        specifier: ^18.0.0',
      '        version: 18.3.1(react@18.3.1)',
      'packages:',
      '  react-dom@18.3.1:',
      '    resolution: {integrity: sha512-a}',
      '  react@18.3.1:',
      '    resolution: {integrity: sha512-b}',
      'snapshots:',
      '  react-dom@18.3.1(react@18.3.1):',
      '    dependencies:',
      '      react: 18.3.1',
      '  react@18.3.1: {}',
    ].join('\n');
    assert.deepEqual(
      parsePnpmLockfile(text).map((p) => [p.name, p.version, p.dev, p.paths]),
      [
        ['react', '18.3.1', false, ['react@18.3.1']],
        ['react-dom', '18.3.1', false, ['react-dom@18.3.1']],
      ],
    );
  });

  it('reads a non-default registry tarball and tells a remote tarball from the registry', () => {
    const text = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  lib@1.0.0:',
      '    resolution: {integrity: sha512-a, tarball: https://npm.corp.example/lib/-/lib-1.0.0.tgz}',
      '  odd@1.0.0:',
      '    resolution: {tarball: https://example.com/downloads/odd.tgz}',
      '  local@file:vendor/local:',
      '    resolution: {directory: vendor/local, type: directory}',
      '    version: 0.1.0',
    ].join('\n');
    const got = parsePnpmLockfile(text);
    assert.deepEqual(
      got.map((p) => [p.name, p.source, p.resolved]),
      [
        ['lib', 'registry', 'https://npm.corp.example/lib/-/lib-1.0.0.tgz'],
        ['local', 'file', undefined],
        ['odd', 'remote', 'https://example.com/downloads/odd.tgz'],
      ],
    );
  });

  it('scans both documents of a pnpm 11+ lockfile, the env one (pnpm itself) as prod', () => {
    const env = [
      '---',
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    configDependencies: {}',
      '    packageManagerDependencies:',
      '      pnpm:',
      '        specifier: 12.16.1',
      '        version: 12.16.1',
      'packages:',
      '  pnpm@12.16.1:',
      '    resolution: {integrity: sha512-p}',
      '  pnpm-linux@12.16.1:',
      '    resolution: {integrity: sha512-l}',
      'snapshots:',
      '  pnpm@12.16.1:',
      '    optionalDependencies:',
      '      pnpm-linux: 12.16.1',
      '  pnpm-linux@12.16.1:',
      '    optional: true',
      '',
      '---',
    ].join('\n');
    const pkgs = parsePnpmLockfile(`${env}\n${fixture('pnpm-v9.yaml')}`);
    assert.equal(pkgs.length, 42);
    assert.deepEqual(
      pkgs.filter((p) => p.name.startsWith('pnpm')).map((p) => [p.name, p.dev, p.optional]),
      [
        ['pnpm', false, false],
        ['pnpm-linux', false, true],
      ],
    );
    assert.deepEqual(ids(pkgs.filter((p) => !p.name.startsWith('pnpm')), true), ids(npm, true));
  });

  it('rejects versions it cannot read', () => {
    assert.throws(() => parsePnpmLockfile("lockfileVersion: 5.4\npackages: {}"), /need 6\.x or 9\.x/);
    assert.throws(() => parsePnpmLockfile('- a list'), InputError);
    assert.throws(
      () => parsePnpmLockfile("lockfileVersion: '9.0'\npackages: {}\nsnapshots:\n  ghost@1.0.0: {}"),
      /no packages entry/,
    );
  });
});

describe('parseYarnLockfile', () => {
  it('reads Yarn 1 git and remote entries and keeps the resolved URL', () => {
    const pkgs = parseYarnLockfile(fixture('yarn-v1.lock'));
    const git = pkgs.find((p) => p.source === 'git');
    assert.equal(git?.name, 'is-number');
    const debug = pkgs.find((p) => p.name === 'debug');
    assert.match(debug?.resolved ?? '', /^https:\/\/registry\.yarnpkg\.com\/debug\/-\/debug-4\.3\.4\.tgz#/);
    assert.match(debug?.integrity ?? '', /^sha512-/);

    const remote = parseYarnLockfile(
      '# yarn lockfile v1\n\n"x@https://example.com/x.tgz":\n  version "1.0.0"\n  resolved "https://example.com/x.tgz#abc"\n',
    );
    assert.equal(remote[0]?.source, 'remote');
  });

  it('skips Yarn 2+ workspaces and reads patched packages as the registry base', () => {
    const text = [
      '__metadata:',
      '  version: 8',
      '',
      '"app@workspace:.":',
      '  version: 0.0.0-use.local',
      '  resolution: "app@workspace:."',
      '',
      '"resolve@patch:resolve@npm%3A^1.22.0#~builtin<compat/resolve>":',
      '  version: 1.22.8',
      '  resolution: "resolve@patch:resolve@npm%3A1.22.8#~builtin<compat/resolve>::version=1.22.8&hash=c3c19d"',
    ].join('\n');
    assert.deepEqual(parseYarnLockfile(text).map((p) => [p.name, p.version, p.source]), [
      ['resolve', '1.22.8', 'registry'],
    ]);
  });

  it('rejects what is not a yarn lockfile, and unknown protocols', () => {
    assert.throws(() => parseYarnLockfile('just text\n'), InputError);
    assert.throws(
      () => parseYarnLockfile('__metadata:\n  version: 8\n"x@weird:1":\n  version: 1.0.0\n  resolution: "x@weird:1"\n'),
      /unknown resolution protocol/,
    );
  });
});

describe('parseBunLockfile', () => {
  it('resolves nested copies the way the installer does', () => {
    const text = `{
      // comments and trailing commas are allowed
      "lockfileVersion": 1,
      "workspaces": { "": { "name": "app", "devDependencies": { "tool": "1.0.0", }, "dependencies": { "lib": "1.0.0" } } },
      "packages": {
        "lib": ["lib@1.0.0", "", { "dependencies": { "shared": "^1.0.0" } }, "sha512-a"],
        "tool": ["tool@1.0.0", "", { "dependencies": { "shared": "^2.0.0" } }, "sha512-b"],
        "tool/shared": ["shared@2.0.0", "", {}, "sha512-c"],
        "shared": ["shared@1.0.0", "", {}, "sha512-d"],
        "local": ["local@file:./local", {}],
      },
    }`;
    assert.deepEqual(
      parseBunLockfile(text).map((p) => `${p.name}@${p.version} ${p.source}${p.dev ? ' dev' : ''}`),
      ['lib@1.0.0 registry', 'local@file:./local file', 'shared@1.0.0 registry', 'shared@2.0.0 registry dev', 'tool@1.0.0 registry dev'],
    );
  });

  it('rejects broken JSONC and unknown versions', () => {
    assert.throws(() => parseBunLockfile('{ "lockfileVersion": 1, '), /not valid JSONC/);
    assert.throws(() => parseBunLockfile('{ "lockfileVersion": 9, "packages": {} }'), /lockfileVersion 9/);
    assert.throws(
      () => parseBunLockfile('{ "lockfileVersion": 1, "packages": { "x": "x@1.0.0" } }'),
      /not a \[name@version/,
    );
  });
});

describe('parseLockfile', () => {
  it('picks the parser by file name and warns about yarn dev dependencies', () => {
    assert.equal(parseLockfile('x/pnpm-lock.yaml', fixture('pnpm-v9.yaml')).packages.length, 40);
    assert.equal(parseLockfile('bun.lock', fixture('bun.lock')).packages.length, 40);
    assert.equal(parseLockfile('npm-shrinkwrap.json', fixture('npm-package-lock.json')).packages.length, 40);
    const yarn = parseLockfile('yarn.lock', fixture('yarn-v1.lock'));
    assert.equal(yarn.packages.length, 40);
    assert.match(yarn.warnings[0] ?? '', /does not record dev dependencies/);
  });

  it('rejects the binary bun.lockb with the command that writes bun.lock', () => {
    assert.throws(() => parseLockfile('bun.lockb', ''), /--save-text-lockfile/);
  });

  it('rejects unknown files', () => {
    assert.throws(() => parseLockfile('requirements.txt', ''), /unknown lockfile type/);
    assert.throws(() => parseLockfile('config.yaml', 'a: 1'), /not a pnpm lockfile/);
  });
});

describe('findLockfile', () => {
  const dirs: string[] = [];
  after(async () => Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))));
  const dirWith = async (...files: string[]) => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-find-'));
    dirs.push(dir);
    await mkdir(join(dir, 'node_modules'));
    for (const f of files) await writeFile(join(dir, f), '');
    return dir;
  };

  it('finds the one lockfile, preferring npm-shrinkwrap.json and bun.lock', async () => {
    let dir = await dirWith('package.json', 'pnpm-lock.yaml');
    assert.equal(await findLockfile(dir), join(dir, 'pnpm-lock.yaml'));
    dir = await dirWith('package-lock.json', 'npm-shrinkwrap.json');
    assert.equal(await findLockfile(dir), join(dir, 'npm-shrinkwrap.json'));
    dir = await dirWith('bun.lockb', 'bun.lock');
    assert.equal(await findLockfile(dir), join(dir, 'bun.lock'));
  });

  it('refuses to guess between package managers, or when there is none', async () => {
    await assert.rejects(findLockfile(await dirWith('package-lock.json', 'yarn.lock')), /several lockfiles/);
    await assert.rejects(findLockfile(await dirWith('package.json')), /no lockfile/);
  });
});
