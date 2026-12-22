import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { InputError, ServiceError } from '../errors.ts';
import { fetchBytes, TooLargeError, type HttpOptions } from '../http.ts';
import { mapLimit } from '../pool.ts';
import { registryBase, type RegistryFacts } from '../registry/registry.ts';
import { clean } from '../text.ts';
import type { LockedPackage, Signal } from '../types.ts';
import { analyzeContents, CONTENT_POINTS } from './analyze.ts';
import { installCode, type Contents } from './install-code.ts';
import { readTgz, TarError } from './tar.ts';

/**
 * The content check: download the tarballs of versions that already look suspicious, and
 * of the version before each, and compare what they contain. Nothing is extracted to
 * disk or run. Failures are warnings: this check adds evidence, a scan does not depend
 * on it.
 */

export interface ContentTarget {
  pkg: LockedPackage;
  /** The tarball URL the registry check used. */
  tarball: string;
  facts: RegistryFacts;
}

export interface ContentOptions {
  cacheDir: string;
  /** At most this many packages are checked per run; the rest are named in a warning. */
  limit?: number;
  /** Compressed tarball size above which a package is skipped. */
  maxBytes?: number;
  http?: HttpOptions;
}

export interface ContentResult {
  /** By `name@version`; only packages with a content signal. */
  signals: Map<string, Signal[]>;
  /** `name@version` of the packages whose contents were read. */
  checked: string[];
  warnings: string[];
}

const CACHE_FILE = 'content.json';
/** 4: binding.gyp is followed; editor settings and self-deletion count as capabilities. */
const CACHE_VERSION = 4;
const DEFAULT_LIMIT = 20;
const DEFAULT_MAX_BYTES = 32 * 1024 * 1024;
const TIMEOUT_MS = 120_000;
/**
 * Packages read at once. Each holds its tarball and the previous version's in memory,
 * up to 128 MB unpacked apiece: two at a time bounds a scan to about half a gigabyte.
 */
const CONCURRENCY = 2;

interface Cache {
  v: number;
  /** By `tarball#integrity#previous version`: the same inputs give the same verdict. */
  entries: Record<string, Verdict>;
}

interface Verdict {
  signals: Signal[];
  /** Install-time code that could not be read (InstallCode.unread). */
  unread: string[];
}

/**
 * Whether a scan reads the package's contents: a registry package whose URL is trusted,
 * uploaded within the comparison window, with a registry signal or an install script.
 */
export function wantsContentCheck(facts: RegistryFacts | undefined, registrySignals: readonly Signal[]): boolean {
  if (!facts?.current || facts.removed || facts.old) return false;
  return registrySignals.length > 0 || facts.current.hasInstallScript;
}

export async function checkContents(targets: readonly ContentTarget[], opts: ContentOptions): Promise<ContentResult> {
  const limit = opts.limit ?? DEFAULT_LIMIT;
  const chosen = targets.slice(0, limit);
  const warnings: string[] = [];
  if (targets.length > limit) {
    const rest = targets.slice(limit).map((t) => `${t.pkg.name}@${t.pkg.version}`);
    warnings.push(`content check limited to ${limit} packages; not checked: ${rest.join(', ')}`);
  }
  const cache = await readCache(opts.cacheDir);
  const signals = new Map<string, Signal[]>();
  const checked: string[] = [];
  const skipped: string[] = [];
  const unread: string[] = [];
  const report = (id: string, verdict: Verdict) => {
    checked.push(id);
    if (verdict.signals.length > 0) signals.set(id, verdict.signals);
    if (verdict.unread.length > 0) unread.push(`${id} (${verdict.unread.join('; ')})`);
  };

  await mapLimit(chosen, CONCURRENCY, async (t) => {
    const id = `${t.pkg.name}@${t.pkg.version}`;
    const previous = t.facts.previous?.version;
    const key = `${t.tarball}#${t.pkg.integrity ?? ''}#${previous ?? ''}`;
    const cached = cache.entries[key];
    if (cached) {
      report(id, cached);
      return;
    }
    try {
      const found = await checkOne(t, previous, opts);
      cache.entries[key] = found;
      report(id, found);
    } catch (err) {
      if (err instanceof TooLargeError || err instanceof TarError) {
        skipped.push(`${id} (${clean((err as Error).message.replace(/^\S+: /, ''), 80)})`);
        return;
      }
      // Any failed download, a 5xx or a timeout included: this check adds evidence, and a
      // flaky tarball must not turn the whole scan into an error. The warning names it.
      if (err instanceof ServiceError) {
        skipped.push(`${id} (${err.status !== undefined ? `HTTP ${err.status}` : 'download failed'})`);
        return;
      }
      throw err;
    }
  });

  if (skipped.length > 0) warnings.push(`content check skipped for ${skipped.length} package(s): ${skipped.join(', ')}`);
  if (unread.length > 0) {
    warnings.push(`install code of ${unread.length} package(s) could not be read in full: ${unread.sort().join(', ')}`);
  }
  await writeCache(opts.cacheDir, cache);
  return { signals, checked: checked.sort(), warnings };
}

async function checkOne(t: ContentTarget, previous: string | undefined, opts: ContentOptions): Promise<Verdict> {
  const http = { timeoutMs: TIMEOUT_MS, ...opts.http };
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  const bytes = await fetchBytes(t.tarball, http, maxBytes);
  const mismatch = integrityMismatch(bytes, t.pkg.integrity);
  if (mismatch) {
    const text = `the registry served a tarball that does not match the lockfile's ${mismatch} hash`;
    return {
      signals: [{ code: 'content-integrity-mismatch', text, points: CONTENT_POINTS.integrityMismatch }],
      unread: [],
    };
  }
  const current = { version: t.pkg.version, files: readTgz(bytes) };
  let before: Contents | undefined;
  if (previous) {
    const base = registryBase(t.pkg.name, t.tarball);
    const file = `${t.pkg.name.slice(t.pkg.name.lastIndexOf('/') + 1)}-${previous}.tgz`;
    try {
      before = { version: previous, files: readTgz(await fetchBytes(`${base}/${t.pkg.name}/-/${file}`, http, maxBytes)) };
    } catch (err) {
      // Without the previous version, compare with nothing: only first-release rules apply.
      if (!(err instanceof TooLargeError || err instanceof TarError || err instanceof ServiceError)) throw err;
    }
  }
  return { signals: analyzeContents(current, before, t.facts.current), unread: installCode(current).unread };
}

/**
 * The algorithm whose hash differs, or undefined when it matches or cannot be checked
 * (no integrity, or only a format deepwatch does not know, like Yarn 2+ checksums).
 */
export function integrityMismatch(bytes: Uint8Array, integrity: string | undefined): string | undefined {
  if (!integrity) return undefined;
  const order = ['sha512', 'sha384', 'sha256', 'sha1'];
  const hashes = integrity
    .split(/\s+/)
    .map((h) => /^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)$/.exec(h))
    .filter((m): m is RegExpExecArray => m !== null)
    .sort((a, b) => order.indexOf(a[1] as string) - order.indexOf(b[1] as string));
  const best = hashes[0];
  if (!best) return undefined;
  const digest = createHash(best[1] as string).update(bytes).digest('base64');
  return digest === best[2] ? undefined : (best[1] as string);
}

async function readCache(dir: string): Promise<Cache> {
  let text: string;
  try {
    text = await readFile(join(dir, CACHE_FILE), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { v: CACHE_VERSION, entries: {} };
    throw new InputError(`cannot read content cache: ${(err as Error).message}`);
  }
  try {
    const cache = JSON.parse(text) as Cache;
    if (cache.v === CACHE_VERSION && typeof cache.entries === 'object' && cache.entries !== null) return cache;
  } catch {
    // A corrupt cache only costs a re-check.
  }
  return { v: CACHE_VERSION, entries: {} };
}

async function writeCache(dir: string, cache: Cache): Promise<void> {
  const path = join(dir, CACHE_FILE);
  const tmp = `${path}.${process.pid}.tmp`;
  try {
    await mkdir(dir, { recursive: true });
    await writeFile(tmp, JSON.stringify(cache));
    await rename(tmp, path);
  } catch (err) {
    throw new InputError(`cannot write content cache: ${(err as Error).message}`);
  }
}
