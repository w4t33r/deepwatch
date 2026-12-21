import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { LineFinder } from '../../src/lockfile/locate.ts';

describe('LineFinder', () => {
  it('finds an npm entry by its install path, and a lockfile URL on its own line', () => {
    const text = [
      '{',
      '  "packages": {',
      '    "": { "dependencies": { "a": "^1.0.0" } },',
      '    "node_modules/ab": {',
      '      "version": "1.0.0"',
      '    },',
      '    "node_modules/a": {',
      '      "version": "1.0.0",',
      '      "resolved": "https://registry.npmjs.org/@evil/a/-/a-1.0.0.tgz"',
      '    }',
      '  }',
      '}',
    ].join('\n');
    const lines = new LineFinder(text);
    assert.equal(lines.line('node_modules/a'), 7);
    assert.equal(lines.line('node_modules/a', ['registry.npmjs.org/@evil/a/-/a-1.0.0.tgz']), 9);
    assert.equal(lines.line('node_modules/a', ['not/in/the/file']), 7);
    assert.equal(lines.line('node_modules/missing'), undefined);
  });

  it('matches a pnpm key as a whole word, in the packages section first', () => {
    const text = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      a:',
      '        version: 1.0.0',
      'packages:',
      '  ba@1.0.0:',
      '    resolution: {integrity: sha512-x}',
      '  a@1.0.0:',
      '    resolution: {integrity: sha512-y}',
    ].join('\n');
    assert.equal(new LineFinder(text).line('a@1.0.0'), 10);
  });

  it('finds a Yarn 1 entry by the first spec of its header, quoted or not', () => {
    const text = [
      '# yarn lockfile v1',
      '',
      '"@s/a@^1.0.0", "@s/a@^1.1.0":',
      '  version "1.1.0"',
      '',
      'b@^2.0.0, b@^2.1.0:',
      '  version "2.1.0"',
    ].join('\n');
    const lines = new LineFinder(text);
    assert.equal(lines.line('@s/a@^1.0.0, @s/a@^1.1.0'), 3);
    assert.equal(lines.line('b@^2.0.0, b@^2.1.0'), 6);
  });

  it('finds a bun.lock entry in packages, not the same name among the workspace dependencies', () => {
    const text = [
      '{',
      '  "workspaces": { "": { "dependencies": { "a": "^1.0.0" } } },',
      '  "packages": {',
      '    "a": ["a@1.0.0", "", {}, "sha512-x"],',
      '  }',
      '}',
    ].join('\n');
    assert.equal(new LineFinder(text).line('a'), 4);
  });
});
