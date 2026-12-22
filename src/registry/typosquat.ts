import { clean } from '../text.ts';
import type { Signal } from '../types.ts';
import { POPULAR } from './popular.ts';

/**
 * Typosquatting: a name made to be mistaken for a popular package (`lodahs`, `cross-env.js`,
 * `crossenv`, `@types-node/x`). Offline: the popular names ship with deepwatch
 * (popular.ts). A popular name is never a squat itself.
 */

/**
 * Below the 30 that a fresh release (+20) would lift to 50: a legitimate package with a
 * name like a popular one (wouter, tslog) must not fail on each of its releases.
 */
export const TYPOSQUAT_POINTS = 25;

export interface Squat {
  /** The popular package it imitates. */
  target: string;
  /** How, e.g. "one letter off". */
  how: string;
}

/** Lookup tables over a list of popular names. */
export interface PopularIndex {
  names: ReadonlySet<string>;
  /** By separator-free form. */
  byPlain: ReadonlyMap<string, string>;
  /** Unscoped names by length, for the edit-distance search. */
  byLength: ReadonlyMap<number, readonly string[]>;
}

export function popularIndex(list: readonly string[]): PopularIndex {
  const byPlain = new Map<string, string>();
  const byLength = new Map<number, string[]>();
  for (const name of list) {
    const key = plain(name);
    if (!byPlain.has(key)) byPlain.set(key, name);
    if (!name.startsWith('@')) byLength.set(name.length, [...(byLength.get(name.length) ?? []), name]);
  }
  return { names: new Set(list), byPlain, byLength };
}

let defaultIndex: PopularIndex | undefined;

/** Shortest name compared by edit distance: short names are one letter from many others. */
const MIN_EDIT_LENGTH = 6;

/** The popular package `name` imitates, or undefined. */
export function typosquatOf(name: string, index: PopularIndex = (defaultIndex ??= popularIndex(POPULAR))): Squat | undefined {
  const popular = index.names;
  const lower = name.toLowerCase();
  if (popular.has(name) || popular.has(lower)) return undefined;
  const slash = lower.indexOf('/');
  const scope = lower.startsWith('@') && slash > 0 ? lower.slice(0, slash) : undefined;
  const base = scope ? lower.slice(slash + 1) : lower;

  // `crossenv`, `cross_env`, `cross.env` for cross-env: only separators differ.
  const same = index.byPlain.get(plain(lower));
  if (same !== undefined && same !== lower && popular.has(same)) return { target: same, how: 'only separators differ' };

  // `lodash.js`, `node-lodash`, `lodash-js`: a popular name with filler around it.
  for (const filler of [/[-.]?js$/, /^node[-.]?/, /[-.]?node$/]) {
    const stripped = base.replace(filler, '');
    if (stripped !== base && !scope && popular.has(stripped) && stripped.length >= 4) {
      return { target: stripped, how: 'a popular name with "js" or "node" added' };
    }
  }

  // `rnocha` for mocha, `1odash` for lodash: letters that look alike.
  const looks = lower.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/1/g, 'l').replace(/0/g, 'o');
  if (looks !== lower && popular.has(looks)) return { target: looks, how: 'letters that look alike' };

  if (!scope && base.length >= MIN_EDIT_LENGTH) {
    for (const len of [base.length - 1, base.length, base.length + 1]) {
      for (const candidate of index.byLength.get(len) ?? []) {
        if (!popular.has(candidate) || candidate.length < MIN_EDIT_LENGTH) continue;
        if (oneEditApart(base, candidate)) return { target: candidate, how: 'one letter off' };
      }
    }
  }
  return undefined;
}

/** The signal for a name that imitates a popular package, or undefined. */
export function typosquatSignal(name: string): Signal | undefined {
  const squat = typosquatOf(name);
  if (!squat) return undefined;
  const text = `name looks like the popular ${clean(squat.target, 60)} (${squat.how})`;
  return { code: 'typosquat', text, points: TYPOSQUAT_POINTS };
}

function plain(name: string): string {
  return name.replace(/[-_.]/g, '');
}

/**
 * Whether the name `a` is one insertion, deletion, substitution or swap of neighbours
 * away from the popular name `b`.
 */
export function oneEditApart(a: string, b: string): boolean {
  if (a === b) return false;
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  if (a.length === b.length) {
    if (a.slice(i + 1) === b.slice(i + 1)) return !/\d/.test(`${a[i]}${b[i]}`) || i < a.length - 1;
    return a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
  }
  const [long, short] = a.length > b.length ? [a, b] : [b, a];
  if (long.slice(i + 1) !== short.slice(i)) return false;
  // `a` is the name being checked: a trailing digit or `s` it adds is a common legitimate
  // naming (`glob`/`globs`, `ws`/`ws8`); one it drops (`expres`) is not.
  const atEnd = i === long.length - 1;
  return !(long === a && atEnd && /[\ds]/.test(long[i] as string));
}
