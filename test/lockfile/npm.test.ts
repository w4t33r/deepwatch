import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { parseNpmLockfile } from '../../src/lockfile/npm.ts';
import type { LockedPackage } from '../../src/types.ts';

const fixture = readFileSync(new URL('../fixtures/npm/v3-mixed.json', import.meta.url), 'utf8');
const pkgs = parseNpmLockfile(fixture);
const find = (id: string): LockedPackage => {
  const pkg = pkgs.find((p) => `${p.name}@${p.version}` === id);
  assert.ok(pkg, `${id} not found`);
  return pkg;
};

describe('parseNpmLockfile', () => {
  it('returns unique name@version entries, sorted', () => {
    assert.deepEqual(
      pkgs.map((p) => `${p.name}@${p.version}`),
      [
        '@babel/core@7.26.0',
        'esbuild@0.24.0',
        'from-file@1.0.0',
        'from-git@1.0.0',
        'from-url@2.0.0',
        'fsevents@2.3.3',
        'left-pad@1.3.0',
        'lodash@4.17.21',
        'ms@2.1.3',
        'no-resolved@0.0.1',
        'semver@6.3.1',
        'semver@7.6.3',
      ],
    );
  });

  it('skips the root, workspace folders and workspace links', () => {
    assert.ok(!pkgs.some((p) => p.name === 'fixture-app' || p.name === '@fixture/ui'));
  });

  it('uses the real name for npm aliases', () => {
    assert.deepEqual(find('left-pad@1.3.0').paths, ['node_modules/my-left-pad']);
  });

  it('merges copies of the same version: one prod copy makes it prod', () => {
    const ms = find('ms@2.1.3');
    assert.deepEqual(ms.paths, ['node_modules/ms', 'node_modules/lodash/node_modules/ms']);
    assert.equal(ms.dev, false);
  });

  it('keeps nested different versions apart', () => {
    assert.equal(find('semver@6.3.1').dev, true);
    assert.equal(find('semver@7.6.3').dev, false);
  });

  it('reads optional, devOptional and hasInstallScript', () => {
    assert.equal(find('fsevents@2.3.3').optional, true);
    assert.equal(find('fsevents@2.3.3').hasInstallScript, true);
    assert.equal(find('esbuild@0.24.0').optional, true);
    assert.equal(find('lodash@4.17.21').hasInstallScript, false);
  });

  it('classifies the source', () => {
    assert.equal(find('lodash@4.17.21').source, 'registry');
    assert.equal(find('@babel/core@7.26.0').source, 'registry');
    assert.equal(find('esbuild@0.24.0').source, 'registry', 'private registry URL');
    assert.equal(find('no-resolved@0.0.1').source, 'registry');
    assert.equal(find('from-git@1.0.0').source, 'git');
    assert.equal(find('from-file@1.0.0').source, 'file');
    assert.equal(find('from-url@2.0.0').source, 'remote');
  });

  it('keeps resolved and integrity', () => {
    const lodash = find('lodash@4.17.21');
    assert.equal(lodash.resolved, 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz');
    assert.equal(lodash.integrity, 'sha512-fixture-lodash');
  });

  it('accepts lockfileVersion 2', () => {
    const v2 = JSON.stringify({
      lockfileVersion: 2,
      packages: { '': {}, 'node_modules/a': { version: '1.0.0' } },
      dependencies: {},
    });
    assert.equal(parseNpmLockfile(v2).length, 1);
  });

  describe('rejects bad input with InputError', () => {
    const cases: Array<[string, string]> = [
      ['invalid JSON', '{'],
      ['a non-object top level', '[]'],
      ['lockfileVersion 1', JSON.stringify({ lockfileVersion: 1, dependencies: {} })],
      ['missing packages', JSON.stringify({ lockfileVersion: 3 })],
      [
        'an entry without a version',
        JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': {} } }),
      ],
    ];
    for (const [label, text] of cases) {
      it(label, () => assert.throws(() => parseNpmLockfile(text), InputError));
    }
  });
});
