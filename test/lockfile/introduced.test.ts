import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { parseLockfile } from '../../src/lockfile/index.ts';
import { introducedBy, shortestPaths } from '../../src/lockfile/introduced.ts';

const fixture = (name: string) => readFileSync(new URL(`../fixtures/lockfiles/${name}`, import.meta.url), 'utf8');
const manifest = JSON.parse(fixture('package.json')) as Record<string, Record<string, string> | undefined>;
/** package.json's dependencies as `name@spec`, as scan passes them for Yarn 1. */
const pairs = ['dependencies', 'devDependencies', 'optionalDependencies'].flatMap((field) =>
  Object.entries(manifest[field] ?? {}).flatMap(([name, spec]) => [{ name, spec }, { name, spec: `npm:${spec}` }]),
);

describe('introducedBy', () => {
  for (const [file, as] of [
    ['npm-package-lock.json', 'package-lock.json'],
    ['pnpm-v6.yaml', 'pnpm-lock.yaml'],
    ['pnpm-v9.yaml', 'pnpm-lock.yaml'],
    ['yarn-v1.lock', 'yarn.lock'],
    ['yarn-berry.lock', 'yarn.lock'],
    ['bun.lock', 'bun.lock'],
  ] as const) {
    it(`names the direct dependencies a package comes through: ${file}`, () => {
      const via = introducedBy(parseLockfile(as, fixture(file)), pairs);
      assert.deepEqual(via.get('ms@2.1.2'), ['debug@4.3.4']);
      assert.ok(via.get('has-flag@4.0.0')?.includes('chalk@4.1.2'));
      assert.deepEqual(via.get('ms@2.0.0'), ['ms@2.0.0'], 'an alias is a direct dependency under its real name');
      assert.deepEqual(via.get('chalk@4.1.2'), ['chalk@4.1.2']);
    });
  }

  it('finds no roots in Yarn 1 without package.json', () => {
    assert.equal(introducedBy(parseLockfile('yarn.lock', fixture('yarn-v1.lock'))).size, 0);
  });

  it('resolves nested node_modules and workspace links the way Node does', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { workspaces: ['packages/app'], dependencies: { a: '^1.0.0' } },
        'packages/app': { dependencies: { b: '^2.0.0' } },
        'node_modules/app': { resolved: 'packages/app', link: true },
        'node_modules/a': { version: '1.0.0', dependencies: { b: '^1.0.0', c: '^1.0.0' } },
        'node_modules/a/node_modules/b': { version: '1.5.0' },
        'node_modules/b': { version: '2.0.0', dependencies: { c: '^1.0.0' } },
        'node_modules/c': { version: '1.0.0' },
      },
    });
    const via = introducedBy(parseLockfile('package-lock.json', lock));
    assert.deepEqual(via.get('b@1.5.0'), ['a@1.0.0'], 'the nested copy is a\'s');
    assert.deepEqual(via.get('b@2.0.0'), ['b@2.0.0'], 'the workspace depends on it directly');
    assert.deepEqual(via.get('c@1.0.0'), ['a@1.0.0', 'b@2.0.0']);
  });
});

describe('shortestPaths', () => {
  it('gives the chain from a direct dependency down, in every format', () => {
    for (const [file, as] of [
      ['npm-package-lock.json', 'package-lock.json'],
      ['pnpm-v9.yaml', 'pnpm-lock.yaml'],
      ['yarn-v1.lock', 'yarn.lock'],
      ['yarn-berry.lock', 'yarn.lock'],
      ['bun.lock', 'bun.lock'],
    ] as const) {
      const paths = shortestPaths(parseLockfile(as, fixture(file)), ['ms@2.1.2', 'has-flag@4.0.0', 'chalk@4.1.2', 'no@1.0.0'], pairs);
      assert.deepEqual(paths.get('ms@2.1.2'), ['debug@4.3.4', 'ms@2.1.2'], file);
      assert.deepEqual(paths.get('has-flag@4.0.0'), ['supports-color@7.2.0', 'has-flag@4.0.0'], `${file}: also a direct dependency`);
      assert.deepEqual(paths.get('chalk@4.1.2'), ['chalk@4.1.2'], file);
      assert.equal(paths.size, 3, 'an unknown package has no chain');
    }
  });

  it('takes the shortest one, and ends on a cycle', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: { a: '1', z: '1' } },
        'node_modules/a': { version: '1.0.0', dependencies: { b: '1' } },
        'node_modules/b': { version: '1.0.0', dependencies: { bad: '1', a: '1' } },
        'node_modules/z': { version: '1.0.0', dependencies: { bad: '1' } },
        'node_modules/bad': { version: '1.0.0', dependencies: { a: '1' } },
      },
    });
    const paths = shortestPaths(parseLockfile('package-lock.json', lock), ['bad@1.0.0', 'none@1.0.0']);
    assert.deepEqual([...paths], [['bad@1.0.0', ['z@1.0.0', 'bad@1.0.0']]]);
  });
});
