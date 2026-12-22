import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { defaultCacheDir } from '../src/cache-dir.ts';

describe('defaultCacheDir', () => {
  it('is the cache folder of the user on each platform', () => {
    assert.equal(defaultCacheDir({}, 'linux', '/home/a'), '/home/a/.cache/deepwatch');
    assert.equal(defaultCacheDir({}, 'darwin', '/Users/a'), '/Users/a/Library/Caches/deepwatch');
    assert.equal(defaultCacheDir({}, 'win32', 'C:\\Users\\a'), 'C:\\Users\\a\\AppData\\Local\\deepwatch\\Cache');
    assert.equal(defaultCacheDir({ LOCALAPPDATA: 'D:\\Local' }, 'win32', 'C:\\Users\\a'), 'D:\\Local\\deepwatch\\Cache');
  });

  it('follows XDG_CACHE_HOME, unless it is relative and so inside the scanned folder', () => {
    assert.equal(defaultCacheDir({ XDG_CACHE_HOME: '/var/cache/a' }, 'linux', '/home/a'), '/var/cache/a/deepwatch');
    assert.equal(defaultCacheDir({ XDG_CACHE_HOME: 'cache' }, 'linux', '/home/a'), '/home/a/.cache/deepwatch');
    assert.equal(defaultCacheDir({ XDG_CACHE_HOME: '' }, 'linux', '/home/a'), '/home/a/.cache/deepwatch');
  });
});
