import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';

import { readTgz, TarError } from '../../src/content/tar.ts';
import { header, tar, tgz } from '../helpers/tarball.ts';

const text = (files: Map<string, Uint8Array>, path: string) => Buffer.from(files.get(path) ?? []).toString('utf8');

describe('readTgz', () => {
  it('reads regular files and drops the first path segment, as npm does', () => {
    const files = readTgz(tgz({ 'package.json': '{"name":"x"}', 'lib/index.js': 'module.exports = 1' }));
    assert.deepEqual([...files.keys()], ['package.json', 'lib/index.js']);
    assert.equal(text(files, 'lib/index.js'), 'module.exports = 1');
    assert.equal(text(readTgz(tgz({ 'a.js': 'x' }, { prefix: 'whatever/' })), 'a.js'), 'x');
  });

  it('reads long names from pax headers and GNU long-name entries', () => {
    const long = `${'d/'.repeat(60)}deep.js`;
    assert.equal(text(readTgz(tgz({ [long]: 'pax' })), long), 'pax');
    assert.equal(text(readTgz(tgz({ [long]: 'gnu' }, { longNames: 'gnu' })), long), 'gnu');
  });

  it('keeps hostile paths as plain strings that cannot leave the package', () => {
    const files = readTgz(tgz({ '../../etc/passwd': 'x', './a/../b.js': 'y' }));
    assert.deepEqual([...files.keys()], ['passwd', 'b.js']);
  });

  it('refuses a gzip bomb, too many entries, a bad checksum and a truncated archive', () => {
    const bomb = gzipSync(Buffer.alloc(4 * 1024 * 1024));
    assert.throws(() => readTgz(bomb, { maxUnpacked: 1024 * 1024, maxEntries: 10 }), TarError);
    const many = Object.fromEntries(Array.from({ length: 11 }, (_, i) => [`f${i}.js`, '']));
    assert.throws(() => readTgz(tgz(many), { maxUnpacked: 1 << 20, maxEntries: 10 }), /more than 10 entries/);
    const bad = tar({ 'a.js': 'x' });
    bad[0] = 0x41;
    assert.throws(() => readTgz(gzipSync(bad)), /checksum/);
    const cut = Buffer.concat([header('package/a.js', 5000, '0'), Buffer.alloc(512)]);
    assert.throws(() => readTgz(gzipSync(cut)), /truncated/);
    assert.throws(() => readTgz(new Uint8Array([1, 2, 3])), /not a gzip file/);
  });
});
