import { readdir } from 'node:fs/promises';
import { basename, join } from 'node:path';

import { InputError } from '../errors.ts';
import type { LockedPackage } from '../types.ts';
import { parseBunLockfile } from './bun.ts';
import { parseNpmLockfile } from './npm.ts';
import { parsePnpmLockfile } from './pnpm.ts';
import { parseYarnLockfile } from './yarn.ts';

export interface ParsedLockfile {
  packages: LockedPackage[];
  warnings: string[];
}

/** Lockfiles found by `scan` without an argument, in npm's order of precedence. */
const KNOWN = ['npm-shrinkwrap.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];

/** Pick the parser by file name; any other `*.json` is read as an npm lockfile. */
export function parseLockfile(path: string, text: string): ParsedLockfile {
  const name = basename(path);
  rejectUnreadable(path);
  if (name.endsWith('.yaml') || name.endsWith('.yml')) {
    if (!/^lockfileVersion:/m.test(text)) throw new InputError(`${name} is not a pnpm lockfile`);
    return { packages: parsePnpmLockfile(text), warnings: [] };
  }
  if (name === 'yarn.lock' || (name.endsWith('.lock') && /^(# yarn lockfile v1|__metadata:)/m.test(text))) {
    return {
      packages: parseYarnLockfile(text),
      warnings: ['yarn.lock does not record dev dependencies: every package is treated as production'],
    };
  }
  if (name === 'bun.lock' || name.endsWith('.lock')) return { packages: parseBunLockfile(text), warnings: [] };
  if (name.endsWith('.json')) return { packages: parseNpmLockfile(text), warnings: [] };
  throw new InputError(
    `unknown lockfile type: ${name} (expected package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or bun.lock)`,
  );
}

/** Fail early, before reading the file, on a lockfile format deepwatch cannot parse. */
export function rejectUnreadable(path: string): void {
  if (basename(path) === 'bun.lockb') {
    throw new InputError(
      'bun.lockb is binary; deepwatch reads the text lockfile. Run `bun install --save-text-lockfile --frozen-lockfile --lockfile-only` to write bun.lock, then scan that',
    );
  }
}

/**
 * The lockfile in `dir` when none was named. npm-shrinkwrap.json wins over
 * package-lock.json, as in npm; lockfiles of two package managers are ambiguous.
 */
export async function findLockfile(dir: string): Promise<string> {
  let files: Set<string>;
  try {
    files = new Set(await readdir(dir));
  } catch (err) {
    throw new InputError(`cannot list ${dir}: ${(err as Error).message}`);
  }
  const found = KNOWN.filter((f) => files.has(f));
  const chosen = found.filter((f) => !(f === 'package-lock.json' && files.has('npm-shrinkwrap.json')));
  const managers = new Set(chosen.map((f) => (f.startsWith('bun.') ? 'bun' : f)));
  if (chosen.length === 0) {
    throw new InputError(`no lockfile in ${dir} (looked for ${KNOWN.join(', ')}); pass its path`);
  }
  if (managers.size > 1) {
    throw new InputError(`several lockfiles in ${dir}: ${chosen.join(', ')}; pass the one your CI installs from`);
  }
  // bun.lock wins over a leftover bun.lockb: Bun itself prefers the text file.
  return join(dir, chosen.includes('bun.lock') ? 'bun.lock' : (chosen[0] as string));
}
