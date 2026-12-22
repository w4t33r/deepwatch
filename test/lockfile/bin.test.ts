import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { binCommands, binSignal, shadowedCommands } from '../../src/lockfile/bin.ts';
import { readBunLockfile } from '../../src/lockfile/bun.ts';
import { readNpmLockfile } from '../../src/lockfile/npm.ts';
import { readYarnLockfile } from '../../src/lockfile/yarn.ts';
import { hijackSignals } from '../../src/registry/signals.ts';

const shadows = (name: string, bin: unknown) => shadowedCommands(name, binCommands(name, bin));

describe('shadowedCommands', () => {
  it('finds commands that stand in for known ones', () => {
    assert.deepEqual(shadows('evil', { node: 'x.js', evil: 'y.js', NPM: 'z.js' }), ['node', 'NPM']);
    assert.deepEqual(shadows('evil', { '../../git': 'x.js' }), ['git'], 'npm keeps the last part of the name');
    assert.deepEqual(shadows('@evil/node', './x.js'), ['node'], 'one path: named like the package');
  });

  it('leaves alone packages that are the command, and ordinary ones', () => {
    assert.deepEqual(shadows('npm', { npm: 'a', npx: 'b' }), []);
    assert.deepEqual(shadows('corepack', { yarn: 'a', pnpm: 'b', corepack: 'c' }), []);
    assert.deepEqual(shadows('node-linux-x64', { node: 'bin/node' }), []);
    assert.deepEqual(shadows('node-linux-evil', { node: 'bin/node' }), ['node']);
    assert.deepEqual(shadows('typescript', { tsc: 'a', tsserver: 'b' }), []);
    for (const bin of [undefined, null, [], '', 3]) assert.deepEqual(shadows('git', bin), []);
  });

  it('gives a signal that is safe to print', () => {
    assert.equal(binSignal([]), undefined);
    const signal = binSignal(['node', 'npm', 'git', 'curl']);
    assert.equal(signal?.points, 60);
    assert.match(signal?.text ?? '', /"node", "npm", "git" and 1 more/);
  });
});

describe('commands in lockfiles', () => {
  it('are read from npm, Bun and Yarn 2+', () => {
    const npm = readNpmLockfile(
      JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0', bin: { node: 'x.js' } } } }),
    );
    const bun = readBunLockfile(`{ "lockfileVersion": 1, "packages": { "a": ["a@1.0.0", "", { "bin": "x.js" }, "sha512-x"] } }`);
    const berry = readYarnLockfile(
      `__metadata:\n  version: 8\n\n"a@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "a@npm:1.0.0"\n  bin:\n    node: x.js\n  languageName: node\n  linkType: hard\n`,
    );
    assert.deepEqual([npm, bun, berry].map((d) => d.entries[0]?.bin), [['node'], ['a'], ['node']]);
  });

  it('come from the registry when the lockfile has none', () => {
    const current = { version: '1.0.0', hasInstallScript: false, provenance: false, shadows: ['node'] };
    assert.deepEqual(hijackSignals({ current }, new Date(), 72).map((s) => s.code), ['bin-shadows-command']);
  });
});
