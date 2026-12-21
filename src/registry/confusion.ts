import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { InputError, ServiceError } from '../errors.ts';
import { fetchHead, fetchJson, type HttpOptions } from '../http.ts';
import { mapLimit } from '../pool.ts';
import { compareVersions } from '../semver.ts';
import { clean } from '../text.ts';
import type { LockedPackage, Signal } from '../types.ts';
import { tarballUrl } from './registry.ts';

/**
 * Dependency confusion: a package that comes from a private registry, and whose name
 * also exists on public npmjs. An install that misses the private registry setting (a
 * new CI runner, a developer machine, `npm install` without the lockfile) takes the
 * public package instead, which is what the attack relies on.
 *
 * A proxy registry (Artifactory, Verdaccio) that mirrors npmjs serves public packages
 * too: those have the same version on npmjs and are fine. The exception is a package
 * in a scope the .npmrc sends to the private registry: it is internal by configuration,
 * so the same version on npmjs is worth a look. A proxy that already served a public
 * package under an unscoped internal name looks just like a mirror, and is not caught.
 */

export const CONFUSION_POINTS = 40;

export interface ConfusionOptions {
  cacheDir: string;
  /** Scopes an .npmrc sends to a private registry (RegistryConfig.privateScopes). */
  privateScopes: readonly string[];
  concurrency?: number;
  http?: HttpOptions;
}

export interface ConfusionResult {
  /** By `name@version`. */
  signals: Map<string, Signal[]>;
  warnings: string[];
}

const NPMJS = 'https://registry.npmjs.org';
const CORGI = 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8';
const CACHE_FILE = 'confusion.json';
const CACHE_VERSION = 1;

interface Cache {
  v: number;
  /** `tarball URL` of packages whose version npmjs has too: a mirror, for good. */
  mirrors: string[];
}

/** Packages whose tarball the lockfile records on a registry other than npmjs or yarnpkg. */
export function fromPrivateRegistry(p: LockedPackage): boolean {
  return p.source === 'registry' && p.resolved?.startsWith('http') === true && !tarballUrl(p).startsWith(`${NPMJS}/`);
}

export async function checkConfusion(pkgs: readonly LockedPackage[], opts: ConfusionOptions): Promise<ConfusionResult> {
  const candidates = pkgs.filter(fromPrivateRegistry);
  const signals = new Map<string, Signal[]>();
  if (candidates.length === 0) return { signals, warnings: [] };
  const cache = await readCache(opts.cacheDir);
  const mirrors = new Set(cache.mirrors);
  const unclaimed: string[] = [];
  const scopes = new Set(opts.privateScopes.map((s) => s.toLowerCase()));

  await mapLimit(candidates, opts.concurrency ?? 8, async (p) => {
    const id = `${p.name}@${p.version}`;
    const own = tarballUrl(p);
    if (mirrors.has(own)) return;
    const scope = p.name.startsWith('@') ? p.name.slice(0, p.name.indexOf('/')).toLowerCase() : undefined;
    const internal = scope !== undefined && scopes.has(scope);
    const host = clean(new URL(own).host, 60);

    const base = p.name.slice(p.name.lastIndexOf('/') + 1);
    const head = await fetchHead(`${NPMJS}/${p.name}/-/${base}-${p.version}.tgz`, opts.http);
    if (head.status >= 200 && head.status < 300) {
      if (!internal) {
        mirrors.add(own);
        return;
      }
      signals.set(id, [
        {
          code: 'public-name-clash',
          text: `${scope} is sent to ${host}, but npmjs has this very version too: unless your organization publishes it there, a proxy may have served the public package`,
          points: CONFUSION_POINTS,
        },
      ]);
      return;
    }

    let doc: unknown;
    try {
      doc = await fetchJson(`${NPMJS}/${encodeName(p.name)}`, { headers: { accept: CORGI } }, opts.http);
    } catch (err) {
      if (err instanceof ServiceError && (err.status === 404 || err.status === 410)) {
        if (scope === undefined) unclaimed.push(p.name);
        return;
      }
      throw err;
    }
    const tags = isObject(doc) && isObject(doc['dist-tags']) ? doc['dist-tags'] : {};
    const latest = typeof tags['latest'] === 'string' ? tags['latest'] : undefined;
    const higher = latest !== undefined && (compareVersions(latest, p.version) ?? 0) > 0;
    signals.set(id, [
      {
        code: 'public-name-clash',
        text:
          `from ${host}, but npmjs has a public package of this name` +
          (latest === undefined ? '' : ` (latest ${clean(latest, 40)})`) +
          (higher ? ': an install without the private registry setting takes the public one' : ''),
        points: CONFUSION_POINTS,
      },
    ]);
  });

  await writeCache(opts.cacheDir, { v: CACHE_VERSION, mirrors: [...mirrors].sort() });
  const warnings = unclaimed.length === 0
    ? []
    : [
        `${unclaimed.length} package(s) from a private registry have names nobody owns on npmjs, so anyone ` +
          `could publish them there: claim the names or move them under a scope you own: ${unclaimed.sort().join(', ')}`,
      ];
  return { signals, warnings };
}

function encodeName(name: string): string {
  return name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
}

async function readCache(dir: string): Promise<Cache> {
  let text: string;
  try {
    text = await readFile(join(dir, CACHE_FILE), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { v: CACHE_VERSION, mirrors: [] };
    throw new InputError(`cannot read confusion cache: ${(err as Error).message}`);
  }
  try {
    const cache = JSON.parse(text) as Cache;
    if (cache.v === CACHE_VERSION && Array.isArray(cache.mirrors)) return cache;
  } catch {
    // A corrupt cache only costs a re-check.
  }
  return { v: CACHE_VERSION, mirrors: [] };
}

async function writeCache(dir: string, cache: Cache): Promise<void> {
  const path = join(dir, CACHE_FILE);
  const tmp = `${path}.${process.pid}.tmp`;
  try {
    await mkdir(dir, { recursive: true });
    await writeFile(tmp, JSON.stringify(cache));
    await rename(tmp, path);
  } catch (err) {
    throw new InputError(`cannot write confusion cache: ${(err as Error).message}`);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
