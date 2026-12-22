import { homedir } from 'node:os';
import { posix, win32 } from 'node:path';

import type { Env } from './types.ts';

/** The default until 0.3.0, in the folder being scanned. */
export const OLD_CACHE_DIR = '.deepwatch-cache';

/**
 * Where KEV, EPSS and registry facts are kept without `--cache-dir`: the user's cache
 * folder. Never the scanned repository: a pull request could commit a cache there that
 * calls a malicious version old and checked.
 */
export function defaultCacheDir(env: Env, platform: string = process.platform, home: string = homedir()): string {
  if (platform === 'win32') {
    const local = env['LOCALAPPDATA'];
    return win32.join(local && win32.isAbsolute(local) ? local : win32.join(home, 'AppData', 'Local'), 'deepwatch', 'Cache');
  }
  // The XDG specification says to ignore a relative path.
  const xdg = env['XDG_CACHE_HOME'];
  if (xdg && posix.isAbsolute(xdg)) return posix.join(xdg, 'deepwatch');
  return platform === 'darwin' ? posix.join(home, 'Library', 'Caches', 'deepwatch') : posix.join(home, '.cache', 'deepwatch');
}
