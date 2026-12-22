import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { InputError, NotJsonError, ServiceError } from '../errors.ts';
import { fetchHead, fetchJson, type HttpOptions } from '../http.ts';
import { binCommands, shadowedCommands } from '../lockfile/bin.ts';
import { isRemoteSpec } from '../lockfile/spec.ts';
import { mapLimit } from '../pool.ts';
import { compareVersions } from '../semver.ts';
import type { LockedPackage } from '../types.ts';
import { riskyScripts, type RiskyScript } from './scripts.ts';

/** What the registry says about one published version. */
export interface VersionFacts {
  version: string;
  hasInstallScript: boolean;
  /** Bytes, as reported by the registry. */
  unpackedSize?: number;
  /** The version carries a provenance attestation (built in CI, linked to a repo). */
  provenance: boolean;
  /** Names in `dependencies` and `optionalDependencies`; absent when there are none. */
  dependencies?: string[];
  /** Those of them that come from git or a URL instead of the registry. */
  remoteDependencies?: string[];
  /** Commands it installs over ones it has no claim to, e.g. `node` (see lockfile/bin.ts). */
  shadows?: string[];
  /** Where the provenance says it was built. Read only when both versions have provenance. */
  provenanceSource?: ProvenanceSource;
  /** The registry serves something else than an attestation at its address: the source is unknown. */
  provenanceBroken?: boolean;
}

/** The repository and workflow a provenance attestation names, e.g. github.com/o/r. */
export interface ProvenanceSource {
  /** `host/owner/repo`, lowercased, without scheme, `.git` or ref. */
  repository: string;
  /** Path of the workflow file, e.g. `.github/workflows/release.yml`. */
  workflow: string;
  /** What was built, e.g. `refs/heads/main` or `refs/tags/v1.2.3`. */
  ref?: string;
  /** What started the workflow, e.g. `push`. */
  event?: string;
}

export interface RegistryFacts {
  /**
   * The tarball's Last-Modified. Equals the publish time for recent versions, but old
   * tarballs get re-uploaded, so on its own it only proves "not newer than this".
   */
  uploadedAt?: string;
  /** Exact publish time; looked up only when the upload is recent enough to matter. */
  publishedAt?: string;
  /** The npm registry no longer serves this version. npm removes malware this way. */
  removed?: boolean;
  /** Uploaded before the comparison window: not compared with the previous version. */
  old?: boolean;
  current?: VersionFacts;
  /**
   * The version to compare with; absent for a first release. Within the cooldown: the
   * highest version below that came out at least a cooldown earlier, since a takeover often
   * publishes twice and the second release looks like the first. Otherwise, or when there
   * is none, the highest version below.
   */
  previous?: VersionFacts;
  /** The highest version below, when `previous` is an earlier one. */
  skipped?: VersionFacts;
  /** Install hooks that the current version adds, e.g. { postinstall: "node setup.js" }. */
  newScripts?: Record<string, string>;
  /** Install hooks whose command looks like a payload (see scripts.ts), new or not. */
  riskyScripts?: RiskyScript[];
  /**
   * Other release versions published within 24 hours of this one; looked up within the
   * cooldown. A takeover often publishes several lines at once (ua-parser-js 0.7.29,
   * 0.8.0 and 1.0.0).
   */
  burst?: number;
  /**
   * Days since the package last published any version before this one; looked up within
   * the cooldown. Takeovers favour abandoned packages (coa 2.0.3 came after three years).
   */
  dormantDays?: number;
  /**
   * The npm account that published this version never published an earlier one. Only
   * this flag is kept, never the account's name; looked up within the cooldown.
   */
  newPublisher?: boolean;
  /**
   * The previous version was published by CI (npm's trusted publishing), this one with a
   * person's token; looked up within the cooldown.
   */
  leftTrustedPublisher?: boolean;
  /** Days from the package's very first version to this one; looked up within the cooldown. */
  packageDays?: number;
}

export interface RegistryOptions {
  /** Called after each package, for a progress line. */
  onChecked?: (done: number, total: number) => void;
  cacheDir: string;
  now: Date;
  /** Versions younger than this get an exact publish time. Default 72. */
  cooldownHours?: number;
  /** Versions uploaded within this many days are compared with the previous one. Default 30. */
  compareDays?: number;
  concurrency?: number;
  http?: HttpOptions;
}

export interface RegistryResult {
  /** By `name@version`. Packages that could not be checked are absent. */
  facts: Map<string, RegistryFacts>;
  warnings: string[];
}

const NPMJS = 'https://registry.npmjs.org';
const CACHE_FILE = 'registry.json';
/** 7: remote dependencies, the branch and event of a build, and commands over known ones. */
const CACHE_VERSION = 7;
/** A cached version is asked for again after this long: npm may have removed it since. */
const RECHECK_MS = 24 * 3_600_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'] as const;
const CORGI = 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8';
const PACKUMENT_TIMEOUT_MS = 120_000;

interface Cache {
  v: number;
  /** By tarball URL: the same name@version on two registries is two different things. */
  entries: Record<string, { checkedAt: string; facts: RegistryFacts }>;
}

/**
 * Collect registry facts for registry packages, metadata only (nothing is downloaded
 * or installed). Three steps, so most packages cost one HEAD request:
 *
 * 1. HEAD the tarball. 404/410 on registry.npmjs.org means the version was removed,
 *    unless the lockfile did not name a registry (pnpm, Yarn 2+, Bun) and npmjs has no
 *    such package at all: then it most likely comes from a private registry.
 *    A tarball older than `compareDays` is old: nothing more to check.
 * 2. Recent ones: the abbreviated packument (versions with install-script flag, size,
 *    provenance, dependency names) to compare with the previous version. If an install
 *    hook is new, the single-version document gives its command. If both versions have
 *    provenance, their attestations give the repository and workflow they were built from.
 * 3. Uploads within `cooldownHours`: the full packument for the exact publish time, whether
 *    this version's publisher published any earlier one, and which version to compare with
 *    (see RegistryFacts.previous).
 *
 * A published version does not change, so results are cached by tarball URL, and the
 * verdict must not depend on the cache:
 *
 * - a version younger than the cooldown is looked up every run and never cached: its
 *   burst, publisher and dormancy only count within the cooldown;
 * - cached facts are judged by the version's age today (asScanned), not when they were read;
 * - a cached version gets a new HEAD after a day, since npm may have removed it; removals
 *   themselves are never cached.
 *
 * Only the fields above are kept from the documents; maintainer names and e-mails are
 * never read into the cache.
 */
export async function checkRegistry(
  pkgs: readonly LockedPackage[],
  opts: RegistryOptions,
): Promise<RegistryResult> {
  const cache = await readCache(opts.cacheDir);
  const facts = new Map<string, RegistryFacts>();
  const problems = new Map<string, string[]>();
  const cooldownMs = (opts.cooldownHours ?? 72) * HOUR_MS;
  const judge = (f: RegistryFacts) => asScanned(f, opts.now, opts.cooldownHours, opts.compareDays);
  const isFresh = (f: RegistryFacts) => uploadAge(f, opts.now) < cooldownMs;
  const note = (kind: string, id: string) => problems.set(kind, [...(problems.get(kind) ?? []), id]);

  const wanted = pkgs.filter((p) => p.source === 'registry');
  let done = 0;
  await mapLimit(
    wanted,
    opts.concurrency ?? 16,
    async (pkg) => {
      const id = `${pkg.name}@${pkg.version}`;
      const tarball = tarballUrl(pkg);
      const cached = cache.entries[tarball];
      try {
        if (cached && !isFresh(cached.facts)) {
          const since = opts.now.getTime() - Date.parse(cached.checkedAt);
          const recent = since >= 0 && since < RECHECK_MS;
          if (recent || (await isUnchanged(tarball, cached.facts, opts))) {
            if (!recent) cached.checkedAt = opts.now.toISOString();
            facts.set(id, judge(cached.facts));
            return;
          }
        }
        delete cache.entries[tarball];
        const { facts: found } = await lookup(pkg, tarball, opts);
        if (found === 'no-access') return note('no access (private registry?)', id);
        if (found === 'not-found') return note('not found on their registry', id);
        if (found === 'not-on-npmjs') {
          return note('no such package on registry.npmjs.org (private? the lockfile does not name its registry)', id);
        }
        const judged = judge(found);
        facts.set(id, judged);
        // A broken attestation is asked for again: npm may repair it.
        if (!found.removed && !isFresh(found) && !hasBrokenProvenance(found)) {
          cache.entries[tarball] = { checkedAt: opts.now.toISOString(), facts: judged };
        }
      } catch (err) {
        if (err instanceof ServiceError && err.status !== undefined && err.status < 500) {
          return note(`registry answered HTTP ${err.status}`, id);
        }
        throw err;
      } finally {
        opts.onChecked?.(++done, wanted.length);
      }
    },
  );

  await writeCache(opts.cacheDir, cache);
  const warnings = [...problems].map(
    ([kind, ids]) => `registry check skipped for ${ids.length} package(s), ${kind}: ${ids.join(', ')}`,
  );
  const broken = [...facts].filter(([, f]) => hasBrokenProvenance(f)).map(([id]) => id);
  if (broken.length > 0) {
    warnings.push(`provenance not compared for ${broken.length} package(s), the registry serves a broken attestation: ${broken.join(', ')}`);
  }
  return { facts, warnings };
}

function hasBrokenProvenance(f: RegistryFacts): boolean {
  return f.current?.provenanceBroken === true || f.previous?.provenanceBroken === true;
}

/** Milliseconds since the upload; NaN when the registry gave no date. */
function uploadAge(facts: RegistryFacts, now: Date): number {
  return now.getTime() - (facts.uploadedAt ? Date.parse(facts.uploadedAt) : NaN);
}

/**
 * A packument's `time` without the versions that came out less than `windowMs` before
 * `version`: they may be part of the same takeover. All of it when nothing else is left.
 */
export function settledTimes(
  time: Readonly<Record<string, unknown>>,
  version: string,
  windowMs: number,
): Record<string, unknown> {
  const t0 = Date.parse(String(time[version]));
  const before = Object.entries(time).filter(
    ([v, t]) => v !== version && v !== 'created' && v !== 'modified' && Date.parse(String(t)) <= t0 - windowMs,
  );
  return before.length === 0 ? time : { ...Object.fromEntries(before), [version]: time[version] };
}

/** The highest version below `version`; with `time`, only among the versions it lists. */
function versionBefore(
  versions: Record<string, unknown>,
  version: string,
  time?: Readonly<Record<string, unknown>>,
): VersionFacts | undefined {
  const before = Object.keys(versions)
    .filter((v) => (compareVersions(v, version) ?? 0) < 0 && (time === undefined || Object.hasOwn(time, v)))
    .sort((a, b) => compareVersions(a, b) ?? 0)
    .at(-1);
  return before === undefined ? undefined : versionFacts(before, versions[before]);
}

/** Whether the registry still serves the tarball, and it is the upload the facts are about. */
async function isUnchanged(tarball: string, facts: RegistryFacts, opts: RegistryOptions): Promise<boolean> {
  const head = await fetchHead(tarball, opts.http);
  return head.status < 300 && (head.lastModified === undefined || head.lastModified === facts.uploadedAt);
}

export interface LookupOptions extends RegistryOptions {
  /**
   * For `deepwatch inspect`: no age limits (compare with the previous version and read the
   * full packument however old the upload), install scripts and provenance of both
   * versions, and the documents themselves in the result.
   */
  deep?: boolean;
}

/** The registry documents a deep lookup read, for display. Not cached. */
export interface PackageDocs {
  /** The abbreviated packument's `versions`. */
  versions: Record<string, unknown>;
  /** The full packument. */
  full?: unknown;
  /** Install hooks of the installed and the previous version, from their manifests. */
  scripts: { current?: Record<string, string>; previous?: Record<string, string> };
}

export type Lookup = RegistryFacts | 'no-access' | 'not-found' | 'not-on-npmjs';

/** Registry facts about one package version from `tarball`; see checkRegistry for the steps. */
export async function lookup(
  pkg: LockedPackage,
  tarball: string,
  opts: LookupOptions,
): Promise<{ facts: Lookup; docs?: PackageDocs }> {
  const deep = opts.deep === true;
  const cooldownMs = (opts.cooldownHours ?? 72) * HOUR_MS;
  const compareMs = (opts.compareDays ?? 30) * 24 * HOUR_MS;
  const onNpmjs = tarball.startsWith(`${NPMJS}/`);
  const head = await fetchHead(tarball, opts.http);
  if (head.status === 401 || head.status === 403) return { facts: 'no-access' };
  if (head.status === 404 || head.status === 410) {
    if (!onNpmjs) return { facts: 'not-found' };
    if (!namesRegistry(pkg) && !(await packageExists(pkg.name, opts))) return { facts: 'not-on-npmjs' };
    return deep ? removedTimeline(pkg, registryBase(pkg.name, tarball), opts) : { facts: { removed: true } };
  }
  if (head.status >= 400) {
    throw new ServiceError(`${tarball}: HTTP ${head.status}`, head.status);
  }

  const facts: RegistryFacts = {};
  if (head.lastModified) facts.uploadedAt = head.lastModified;
  const uploaded = head.lastModified ? Date.parse(head.lastModified) : NaN;
  if (!deep && opts.now.getTime() - uploaded > compareMs) return { facts: { ...facts, old: true } };

  const base = registryBase(pkg.name, tarball);
  const corgi = await fetchJson(
    `${base}/${encodeName(pkg.name)}`,
    { headers: { accept: CORGI } },
    { timeoutMs: PACKUMENT_TIMEOUT_MS, ...opts.http },
  );
  const versions = isObject(corgi) && isObject(corgi['versions']) ? corgi['versions'] : {};
  const docs: PackageDocs = { versions, scripts: {} };
  const current = versionFacts(pkg.version, versions[pkg.version]);
  if (!current) return { facts: onNpmjs ? { ...facts, removed: true } : 'not-found', ...(deep && { docs }) };
  const shadows = shadowsOf(pkg.name, versions[pkg.version]);
  if (shadows.length > 0) current.shadows = shadows;
  facts.current = current;

  // Within the cooldown: the exact publish time, and what the package was before the attack.
  let settled: Record<string, unknown> | undefined;
  if (deep || Number.isNaN(uploaded) || opts.now.getTime() - uploaded < cooldownMs) {
    const full = await fetchJson(
      `${base}/${encodeName(pkg.name)}`,
      {},
      { timeoutMs: PACKUMENT_TIMEOUT_MS, ...opts.http },
    );
    docs.full = full;
    const times = isObject(full) && isObject(full['time']) ? full['time'] : {};
    const time = times[pkg.version];
    if (typeof time === 'string' && !Number.isNaN(Date.parse(time))) {
      facts.publishedAt = time;
      // A registry that sends no Last-Modified: the publish time gives the version its age.
      facts.uploadedAt ??= new Date(time).toISOString();
    }
    // By age, not by `deep`: inspect must compare with the same version as a scan.
    if (uploadAge(facts, opts.now) < cooldownMs) settled = settledTimes(times, pkg.version, cooldownMs);
    if (facts.publishedAt) {
      const burst = nearbyVersions(times, pkg.version).filter((n) => !n.version.includes('-')).length;
      if (burst > 0) facts.burst = burst;
      const dormant = daysSinceLastRelease(settled ?? times, pkg.version);
      if (dormant !== undefined) facts.dormantDays = dormant;
      // A registry that lists some publish times only says nothing about the package's age.
      const complete = Object.keys(versions).every((v) => typeof times[v] === 'string');
      const days = complete ? daysSinceFirstRelease(times, pkg.version) : undefined;
      if (days !== undefined) facts.packageDays = days;
    }
    if (isObject(full) && isFirstByPublisher({ ...full, time: settled ?? times }, pkg.version)) {
      facts.newPublisher = true;
    }
  }

  const last = versionBefore(versions, pkg.version);
  const previous = (settled && versionBefore(versions, pkg.version, settled)) ?? last;
  if (previous) facts.previous = previous;
  if (previous && docs.full !== undefined && leftTrustedPublisher(docs.full, pkg.version, previous.version)) {
    facts.leftTrustedPublisher = true;
  }
  if (last && last.version !== previous?.version) facts.skipped = last;

  // A scan compares sources only when both versions have provenance; inspect shows each.
  if (deep || (previous?.provenance && current.provenance)) {
    const [now, before] = await Promise.all([
      current.provenance ? provenanceSource(versions[pkg.version], base, opts) : undefined,
      previous?.provenance ? provenanceSource(versions[previous.version], base, opts) : undefined,
    ]);
    if (now === 'broken') current.provenanceBroken = true;
    else if (now) current.provenanceSource = now;
    if (previous) {
      if (before === 'broken') previous.provenanceBroken = true;
      else if (before) previous.provenanceSource = before;
    }
  }

  if (current.hasInstallScript) {
    docs.scripts.current = await installHooks(base, pkg.name, pkg.version, opts);
    if (!previous?.hasInstallScript) facts.newScripts = docs.scripts.current;
    const risky = riskyScripts(docs.scripts.current);
    if (risky.length > 0) {
      // Only a risky command that is new or changed counts: compare with the previous version.
      if (previous?.hasInstallScript) {
        docs.scripts.previous = await hooksIfReadable(base, pkg.name, previous.version, opts);
        for (const r of risky) if (docs.scripts.previous?.[r.hook] === r.command) r.unchanged = previous.version;
      }
      facts.riskyScripts = risky;
    }
  }
  if (deep && previous?.hasInstallScript && docs.scripts.previous === undefined) {
    docs.scripts.previous = await installHooks(base, pkg.name, previous.version, opts);
  }

  return deep ? { facts, docs } : { facts };
}

/**
 * A removed version, for `inspect`: npm keeps the publish times of removed versions in the
 * full packument, and a takeover often publishes several at once (ua-parser-js 0.7.29,
 * 0.8.0 and 1.0.0). A package removed as a whole has no packument: just `removed`.
 */
async function removedTimeline(
  pkg: LockedPackage,
  base: string,
  opts: RegistryOptions,
): Promise<{ facts: Lookup; docs?: PackageDocs }> {
  const facts: RegistryFacts = { removed: true };
  let full: unknown;
  let corgi: unknown;
  try {
    const http = { timeoutMs: PACKUMENT_TIMEOUT_MS, ...opts.http };
    [corgi, full] = await Promise.all([
      fetchJson(`${base}/${encodeName(pkg.name)}`, { headers: { accept: CORGI } }, http),
      fetchJson(`${base}/${encodeName(pkg.name)}`, {}, http),
    ]);
  } catch (err) {
    if (err instanceof ServiceError && (err.status === 404 || err.status === 410)) return { facts };
    throw err;
  }
  const versions = isObject(corgi) && isObject(corgi['versions']) ? corgi['versions'] : {};
  const times = isObject(full) && isObject(full['time']) ? full['time'] : {};
  const time = times[pkg.version];
  if (typeof time === 'string' && !Number.isNaN(Date.parse(time))) facts.publishedAt = time;
  const previous =
    versionBefore(versions, pkg.version, settledTimes(times, pkg.version, (opts.cooldownHours ?? 72) * HOUR_MS)) ??
    versionBefore(versions, pkg.version);
  if (previous) facts.previous = previous;
  return { facts, docs: { versions, full, scripts: {} } };
}

/**
 * The facts a scan would have collected, from deep ones: nothing but the upload time for
 * an upload older than the comparison window, nothing that only the full
 * packument tells outside the cooldown. Gives `inspect` the same score as `scan`.
 */
export function asScanned(facts: RegistryFacts, now: Date, cooldownHours = 72, compareDays = 30): RegistryFacts {
  if (facts.removed) return facts;
  const age = uploadAge(facts, now);
  if (age > compareDays * 24 * HOUR_MS) {
    return { ...(facts.uploadedAt !== undefined && { uploadedAt: facts.uploadedAt }), old: true };
  }
  if (age >= cooldownHours * HOUR_MS) {
    const {
      publishedAt: _p,
      newPublisher: _n,
      burst: _b,
      dormantDays: _d,
      leftTrustedPublisher: _t,
      packageDays: _a,
      ...rest
    } = facts;
    return rest;
  }
  return facts;
}

/**
 * Other versions published within 24 hours of `version`, from a full packument's `time`,
 * oldest first. Prereleases are included here; callers that count a burst leave them out.
 */
export function nearbyVersions(
  time: Readonly<Record<string, unknown>>,
  version: string,
): Array<{ version: string; publishedAt: string }> {
  const t0 = Date.parse(String(time[version]));
  if (Number.isNaN(t0)) return [];
  return Object.entries(time)
    .filter(([v, t]) => v !== version && v !== 'created' && v !== 'modified' && typeof t === 'string')
    .map(([v, t]) => ({ version: v, publishedAt: t as string }))
    .filter((n) => Math.abs(Date.parse(n.publishedAt) - t0) <= DAY_MS)
    .sort((a, b) => Date.parse(a.publishedAt) - Date.parse(b.publishedAt));
}

/**
 * Whole days between `version` and the latest release of any version before it, by publish
 * time rather than by version number: a backport to an old line is not a revival.
 * Undefined for a first release or when the times are missing.
 */
export function daysSinceLastRelease(time: Readonly<Record<string, unknown>>, version: string): number | undefined {
  const t0 = Date.parse(String(time[version]));
  if (Number.isNaN(t0)) return undefined;
  let last = -Infinity;
  for (const [v, t] of Object.entries(time)) {
    if (v === version || v === 'created' || v === 'modified') continue;
    const at = Date.parse(String(t));
    if (!Number.isNaN(at) && at < t0 && at > last) last = at;
  }
  return last === -Infinity ? undefined : Math.floor((t0 - last) / DAY_MS);
}

/** Whole days from the package's first version to `version`: 0 for the first one itself. */
export function daysSinceFirstRelease(time: Readonly<Record<string, unknown>>, version: string): number | undefined {
  const at = Date.parse(String(time[version]));
  // npm keeps the times of removed versions, so unpublishing does not make an old package new.
  const all = Object.entries(time)
    .filter(([v]) => v !== 'modified')
    .map(([, t]) => Date.parse(String(t)))
    .filter((t) => !Number.isNaN(t));
  return Number.isNaN(at) || all.length === 0 ? undefined : Math.max(0, Math.floor((at - Math.min(...all)) / DAY_MS));
}

/** Whether CI published `previous` as a trusted publisher and somebody's token published `version`. */
function leftTrustedPublisher(full: unknown, version: string, previous: string): boolean {
  const versions = isObject(full) && isObject(full['versions']) ? full['versions'] : {};
  const user = (v: string) => {
    const raw = versions[v];
    return isObject(raw) && isObject(raw['_npmUser']) ? raw['_npmUser'] : undefined;
  };
  const by = user(version);
  return by !== undefined && by['trustedPublisher'] === undefined && user(previous)?.['trustedPublisher'] !== undefined;
}

/** installHooks, or undefined when the registry will not serve that manifest (4xx). */
async function hooksIfReadable(
  base: string,
  name: string,
  version: string,
  opts: RegistryOptions,
): Promise<Record<string, string> | undefined> {
  try {
    return await installHooks(base, name, version, opts);
  } catch (err) {
    if (err instanceof ServiceError && err.status !== undefined && err.status < 500) return undefined;
    throw err;
  }
}

/** The install hooks of one version, from its manifest. */
async function installHooks(
  base: string,
  name: string,
  version: string,
  opts: RegistryOptions,
): Promise<Record<string, string>> {
  const doc = await fetchJson(`${base}/${encodeName(name)}/${encodeURIComponent(version)}`, {}, opts.http);
  const scripts = isObject(doc) && isObject(doc['scripts']) ? doc['scripts'] : {};
  const hooks: Record<string, string> = {};
  for (const hook of INSTALL_HOOKS) {
    if (typeof scripts[hook] === 'string') hooks[hook] = scripts[hook];
  }
  return hooks;
}

/**
 * Whether `version` is the first release its npm account published of this package,
 * judged from the full packument's `_npmUser` and `time`. Names are compared here and
 * dropped. False when it cannot tell: no publisher on this version, or on no earlier one.
 * A trusted publisher (OIDC from a CI workflow) is not a person's account and is not
 * counted: a switch to it is a hardening, not a takeover.
 */
export function isFirstByPublisher(full: unknown, version: string): boolean {
  if (!isObject(full) || !isObject(full['versions']) || !isObject(full['time'])) return false;
  const versions = full['versions'];
  const time = full['time'];
  const publisher = (v: string): { name: string; trusted: boolean } | undefined => {
    const raw = versions[v];
    const user = isObject(raw) && isObject(raw['_npmUser']) ? raw['_npmUser'] : undefined;
    return typeof user?.['name'] === 'string'
      ? { name: user['name'], trusted: user['trustedPublisher'] !== undefined }
      : undefined;
  };
  const by = publisher(version);
  const at = Date.parse(String(time[version]));
  if (!by || by.trusted || Number.isNaN(at)) return false;
  const earlier = new Set(
    Object.keys(versions)
      .filter((v) => v !== version && Date.parse(String(time[v])) < at)
      .flatMap((v) => publisher(v)?.name ?? []),
  );
  return earlier.size > 0 && !earlier.has(by.name);
}

/**
 * The source a version's provenance names, from the attestations the registry links to.
 * Only a URL on the same registry is fetched. A 4xx answer means no source, and a body
 * that is not JSON is marked: npm has served `OK` for chart.js 4.6.2, and one broken
 * attestation must not leave the whole scan without a verdict. This reads
 * what the attestation says; it does not verify its signature.
 */
async function provenanceSource(
  raw: unknown,
  base: string,
  opts: RegistryOptions,
): Promise<ProvenanceSource | 'broken' | undefined> {
  const dist = isObject(raw) && isObject(raw['dist']) ? raw['dist'] : {};
  const url = isObject(dist['attestations']) ? dist['attestations']['url'] : undefined;
  if (typeof url !== 'string' || !sameOrigin(url, base)) return undefined;
  try {
    return readProvenance(await fetchJson(url, {}, opts.http));
  } catch (err) {
    if (err instanceof NotJsonError) return 'broken';
    if (err instanceof ServiceError && err.status !== undefined && err.status < 500) return undefined;
    throw err;
  }
}

/**
 * The repository, workflow, ref and event of the SLSA provenance in an npm attestations document:
 * `predicate.buildDefinition.externalParameters.workflow` (SLSA v1), or
 * `predicate.invocation.configSource` (v0.2, the first npm provenance).
 */
export function readProvenance(doc: unknown): ProvenanceSource | undefined {
  const list = isObject(doc) && Array.isArray(doc['attestations']) ? doc['attestations'] : [];
  for (const att of list) {
    if (!isObject(att) || !String(att['predicateType']).startsWith('https://slsa.dev/provenance/')) continue;
    const bundle = isObject(att['bundle']) ? att['bundle'] : {};
    const payload = isObject(bundle['dsseEnvelope']) ? bundle['dsseEnvelope']['payload'] : undefined;
    if (typeof payload !== 'string') continue;
    let statement: unknown;
    try {
      statement = JSON.parse(Buffer.from(payload, 'base64').toString('utf8'));
    } catch {
      continue;
    }
    const predicate = isObject(statement) && isObject(statement['predicate']) ? statement['predicate'] : {};
    const v1 = dig(predicate, 'buildDefinition', 'externalParameters', 'workflow');
    if (typeof v1?.['repository'] === 'string' && typeof v1['path'] === 'string') {
      const event = dig(predicate, 'buildDefinition', 'internalParameters', 'github')?.['event_name'];
      return {
        repository: normalizeRepo(v1['repository']),
        workflow: v1['path'],
        ...(typeof v1['ref'] === 'string' && { ref: v1['ref'] }),
        ...(typeof event === 'string' && { event }),
      };
    }
    const v02 = dig(predicate, 'invocation', 'configSource');
    if (typeof v02?.['uri'] === 'string' && typeof v02['entryPoint'] === 'string') {
      const ref = /@(refs\/.+)$/.exec(v02['uri'])?.[1];
      const event = dig(predicate, 'invocation', 'environment')?.['GITHUB_EVENT_NAME'];
      return {
        repository: normalizeRepo(v02['uri']),
        workflow: v02['entryPoint'],
        ...(ref !== undefined && { ref }),
        ...(typeof event === 'string' && { event }),
      };
    }
  }
  return undefined;
}

/** `git+https://github.com/O/R.git@refs/heads/main` -> `github.com/o/r`. */
function normalizeRepo(uri: string): string {
  return uri
    .replace(/^git\+/, '')
    .replace(/@refs\/.*$/, '')
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .replace(/\.git$/, '')
    .replace(/\/+$/, '')
    .toLowerCase();
}

function dig(value: Record<string, unknown>, ...keys: string[]): Record<string, unknown> | undefined {
  let at: unknown = value;
  for (const key of keys) at = isObject(at) ? at[key] : undefined;
  return isObject(at) ? at : undefined;
}

function sameOrigin(url: string, base: string): boolean {
  try {
    return new URL(url).origin === new URL(base).origin;
  } catch {
    return false;
  }
}

function versionFacts(version: string, raw: unknown): VersionFacts | undefined {
  if (!isObject(raw)) return undefined;
  const dist = isObject(raw['dist']) ? raw['dist'] : {};
  const facts: VersionFacts = {
    version,
    hasInstallScript: raw['hasInstallScript'] === true,
    provenance: isObject(dist['attestations']) && isObject(dist['attestations']['provenance']),
  };
  if (typeof dist['unpackedSize'] === 'number') facts.unpackedSize = dist['unpackedSize'];
  const deps = [raw['dependencies'], raw['optionalDependencies']].flatMap((d) => (isObject(d) ? Object.keys(d) : []));
  if (deps.length > 0) facts.dependencies = [...new Set(deps)].sort();
  const remote = [raw['dependencies'], raw['optionalDependencies']].flatMap((d) =>
    isObject(d) ? Object.entries(d).flatMap(([n, spec]) => (typeof spec === 'string' && isRemoteSpec(spec) ? [n] : [])) : [],
  );
  if (remote.length > 0) facts.remoteDependencies = [...new Set(remote)].sort();
  return facts;
}

/** Commands that a version document (packument entry or manifest) installs over known ones. */
export function shadowsOf(name: string, raw: unknown): string[] {
  return isObject(raw) ? shadowedCommands(name, binCommands(name, raw['bin'])) : [];
}

/** Whether the lockfile recorded where the tarball comes from, rather than us assuming npmjs. */
function namesRegistry(pkg: Pick<LockedPackage, 'resolved'>): boolean {
  return pkg.resolved?.startsWith('http') === true;
}

/** Whether a registry (npmjs unless `base` says otherwise) knows the package name: 404 on the packument means no. */
export async function packageExists(name: string, opts: RegistryOptions, base = NPMJS): Promise<boolean> {
  try {
    await fetchJson(`${base}/${encodeName(name)}`, { headers: { accept: CORGI } }, {
      timeoutMs: PACKUMENT_TIMEOUT_MS,
      ...opts.http,
    });
    return true;
  } catch (err) {
    if (err instanceof ServiceError && (err.status === 404 || err.status === 410)) return false;
    throw err;
  }
}

/**
 * The tarball URL from the lockfile, or the npmjs one when the lockfile omits it.
 * registry.yarnpkg.com (Yarn 1) is an alias of npmjs, and its `#sha1` suffix is not
 * part of the URL: both are normalized so one package is checked and cached once.
 */
export function tarballUrl(pkg: Pick<LockedPackage, 'name' | 'version' | 'resolved'>): string {
  if (namesRegistry(pkg)) {
    const url = (pkg.resolved as string).replace(/#.*$/, '');
    return url.replace(/^https?:\/\/registry\.yarnpkg\.com\//, `${NPMJS}/`);
  }
  const base = pkg.name.slice(pkg.name.lastIndexOf('/') + 1);
  return `${NPMJS}/${pkg.name}/-/${base}-${pkg.version}.tgz`;
}

/** `https://host/path/@s/n/-/n-1.0.0.tgz` -> `https://host/path`: ask the same registry. */
export function registryBase(name: string, tarball: string): string {
  const at = tarball.indexOf(`/${name}/-/`);
  return at === -1 ? new URL(tarball).origin : tarball.slice(0, at);
}

function encodeName(name: string): string {
  return name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
}

async function readCache(dir: string): Promise<Cache> {
  let text: string;
  try {
    text = await readFile(join(dir, CACHE_FILE), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { v: CACHE_VERSION, entries: {} };
    throw new InputError(`cannot read registry cache: ${(err as Error).message}`);
  }
  try {
    const cache = JSON.parse(text) as Cache;
    if (cache.v === CACHE_VERSION && isObject(cache.entries)) return cache;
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
    throw new InputError(`cannot write registry cache: ${(err as Error).message}`);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
