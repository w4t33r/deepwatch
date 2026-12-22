import { readFile } from 'node:fs/promises';

import { queryOsv } from './advisories/osv.ts';
import { checkContents, wantsContentCheck, type ContentTarget } from './content/check.ts';
import { InputError } from './errors.ts';
import type { HttpOptions } from './http.ts';
import { applyAllowlist, type AllowEntry } from './allowlist.ts';
import { loadIntel, type Intel } from './intel/cache.ts';
import { parseLockfile, rejectUnreadable } from './lockfile/index.ts';
import { binSignal, shadowedCommands } from './lockfile/bin.ts';
import { INTRODUCED_MAX, introducedBy, shortestPaths } from './lockfile/introduced.ts';
import { LineFinder } from './lockfile/locate.ts';
import { allowedRegistries, isUrlSignal, lockfileSignals, manifestDeps } from './lockfile/tamper.ts';
import { checkConfusion } from './registry/confusion.ts';
import { checkRegistry, tarballUrl } from './registry/registry.ts';
import { hijackSignals } from './registry/signals.ts';
import { typosquatSignal } from './registry/typosquat.ts';
import { buildFindings, unjudged, type FailOn, type Finding } from './score.ts';
import type { Env, LockedPackage, Signal } from './types.ts';
import { VERSION } from './version.ts';

export interface ScanOptions {
  lockfile: string;
  failOn: FailOn;
  cacheDir: string;
  /** KEV/EPSS from the cache only. OSV is still queried. */
  offline?: boolean;
  osvUrl?: string;
  /** A release younger than this counts as fresh. Default 72. */
  cooldownHours?: number;
  /** More registries that lockfile URLs may point to (`--registry`), besides npmjs and .npmrc. */
  registries?: string[];
  /** Accepted risk (`--allowlist`): left out of the verdict, kept in the report. */
  allowlist?: readonly AllowEntry[];
  /** Read the tarballs of suspicious versions (`--no-content` turns it off). Default true. */
  content?: boolean;
  /** For `npm_config_registry` and `npm_config_userconfig`. Default: process.env. */
  env?: Env;
  kevUrls?: string[];
  epssBaseUrl?: string;
  http?: HttpOptions;
  now?: () => Date;
  /** Told what the scan is doing, for a progress line. */
  onProgress?: (text: string) => void;
}

export interface Report {
  tool: 'deepwatch';
  /** The deepwatch version that made the report. */
  version: string;
  generatedAt: string;
  lockfile: string;
  failOn: FailOn;
  /** True when at least one finding meets --fail-on: the CLI exits with 1. */
  failed: boolean;
  summary: {
    packages: number;
    /** Registry packages sent to OSV. */
    checked: number;
    /** git/file/remote packages: advisories for a registry name do not apply to them. */
    notChecked: number;
    /** Packages with at least one advisory. */
    vulnerable: number;
    /** Packages with at least one registry hijack signal. */
    flagged: number;
    /** Packages with a lockfile problem: a URL that is not what it should be, no integrity, ... */
    lockfileIssues: number;
    /** Packages whose tarball contents were read (suspicious versions only). */
    contentChecked: number;
    failing: number;
    /** Findings that would fail without the allowlist. */
    allowed: number;
  };
  /** Data freshness; absent when no advisory had a CVE to look up. */
  intel?: {
    kev: { version: string; released: string; fetchedAt: string };
    epss: { scoreDate: string; pastScoreDate?: string; fetchedAt: string };
  };
  warnings: string[];
  findings: Finding[];
}

export async function scan(opts: ScanOptions): Promise<Report> {
  const now = opts.now ?? (() => new Date());
  rejectUnreadable(opts.lockfile);
  const text = await readLockfile(opts.lockfile);
  const parsed = parseLockfile(opts.lockfile, text);
  const pkgs = parsed.packages;
  const warnings: string[] = [...parsed.warnings];

  const config = await allowedRegistries(opts.lockfile, opts.registries ?? [], opts.env ?? process.env);
  warnings.push(...config.warnings);
  const manifest = await manifestDeps(opts.lockfile, warnings);
  const specs = new Set([...parsed.specs, ...manifest.specs]);
  const signals = lockfileSignals(parsed.entries, specs, config.registries, parsed.direct);
  if ([...signals.values()].flat().some((s) => s.code === 'lockfile-foreign-host')) {
    warnings.push(
      'some lockfile URLs point to registries deepwatch was not told about; if you use one, ' +
        'pass --registry <url> or set registry in the .npmrc next to the lockfile',
    );
  }
  // Offline, and for versions of any age. pnpm and Yarn 1 do not record the commands:
  // there the registry tells, for recent versions (signals.ts).
  for (const e of parsed.entries) {
    const signal = binSignal(shadowedCommands(e.name, e.bin ?? []));
    const id = `${e.name}@${e.version}`;
    const known = signals.get(id) ?? [];
    if (signal && !known.some((s) => s.code === signal.code)) signals.set(id, [...known, signal]);
  }
  // A URL that is not what it should be is not fetched, not even for a HEAD request.
  const untrusted = new Set([...signals].filter(([, list]) => list.some(isUrlSignal)).map(([id]) => id));
  const trusted = (p: { name: string; version: string }) => !untrusted.has(`${p.name}@${p.version}`);

  const registry = pkgs.filter((p) => p.source === 'registry');
  const byId = new Map<string, LockedPackage>();
  const idsByName = new Map<string, string[]>();
  for (const p of registry) {
    const id = `${p.name}@${p.version}`;
    byId.set(id, p);
    idsByName.set(p.name, [...(idsByName.get(p.name) ?? []), id]);
  }
  const other = pkgs.filter((p) => p.source !== 'registry');
  if (other.length > 0) {
    const list = other.map((p) => `${p.name}@${p.version} (${p.source})`).join(', ');
    warnings.push(`${other.length} package(s) not from the registry were not checked: ${list}`);
  }

  const cooldownHours = opts.cooldownHours ?? 72;
  const osvOptions = { ...(opts.osvUrl && { baseUrl: opts.osvUrl }), ...(opts.http && { http: opts.http }) };
  const step = opts.onProgress ?? (() => {});
  step(`Looking up ${registry.length} packages`);
  const [osv, facts, confusion] = await Promise.all([
    queryOsv(registry, osvOptions),
    checkRegistry(registry.filter(trusted), {
      cacheDir: opts.cacheDir,
      now: now(),
      cooldownHours,
      onChecked: (done, total) =>
        step(done < total ? `Checking releases on the registry: ${done} of ${total}` : 'Waiting for advisories (OSV)'),
      ...(opts.http && { http: opts.http }),
    }),
    checkConfusion(registry.filter(trusted), {
      cacheDir: opts.cacheDir,
      privateScopes: config.privateScopes,
      ...(opts.http && { http: opts.http }),
    }),
  ]);
  warnings.push(...facts.warnings, ...confusion.warnings);
  for (const [id, found] of confusion.signals) signals.set(id, [...(signals.get(id) ?? []), ...found]);
  const targets: Array<ContentTarget & { points: number }> = [];
  for (const [id, f] of facts.facts) {
    const found: Signal[] = hijackSignals(f, now(), cooldownHours);
    // The lockfile may have told already that it installs a command over a known one.
    const known = signals.get(id) ?? [];
    const fresh = found.filter((s) => s.code !== 'bin-shadows-command' || !known.some((k) => k.code === s.code));
    if (fresh.length > 0) signals.set(id, [...known, ...fresh]);
    const pkg = byId.get(id);
    if (pkg && wantsContentCheck(f, found)) {
      targets.push({ pkg, tarball: tarballUrl(pkg), facts: f, points: found.reduce((n, s) => n + s.points, 0) });
    }
  }

  // Typosquats among the names the project chose, and the names a release newly added.
  const added = [...facts.facts.values()].flatMap((f) =>
    f.previous ? (f.current?.dependencies ?? []).filter((d) => !f.previous?.dependencies?.includes(d)) : [],
  );
  for (const name of new Set([...parsed.directNames, ...manifest.names, ...added])) {
    const squat = typosquatSignal(name);
    if (!squat) continue;
    for (const id of idsByName.get(name) ?? []) {
      signals.set(id, [...(signals.get(id) ?? []), squat]);
    }
  }

  let contentChecked = 0;
  if (opts.content !== false && targets.length > 0) {
    step(`Reading ${targets.length} suspicious tarball(s)`);
    // The most suspicious first, so a limit leaves out the least.
    targets.sort((a, b) => b.points - a.points || (a.pkg.name < b.pkg.name ? -1 : 1));
    const contents = await checkContents(targets, { cacheDir: opts.cacheDir, ...(opts.http && { http: opts.http }) });
    warnings.push(...contents.warnings);
    contentChecked = contents.checked.length;
    for (const [id, found] of contents.signals) signals.set(id, [...(signals.get(id) ?? []), ...found]);
  }

  const cves = new Set([...osv.advisories.values()].flatMap((a) => a.cves));
  let intel: Intel | undefined;
  if (cves.size > 0) {
    step('Loading exploit data (CISA KEV, EPSS)');
    intel = await loadIntel(cves, {
      cacheDir: opts.cacheDir,
      ...(opts.offline && { offline: true }),
      ...(opts.kevUrls && { kevUrls: opts.kevUrls }),
      ...(opts.epssBaseUrl && { epssBaseUrl: opts.epssBaseUrl }),
      ...(opts.http && { http: opts.http }),
      now,
    });
    warnings.push(...intel.warnings);
  }

  // Every package: a tampered entry may not look like a registry package at all.
  const findings = buildFindings(pkgs, osv.byPackage, osv.advisories, intel, opts.failOn, signals);
  const failingAtFirst = findings.filter((f) => f.failing);
  if (opts.allowlist) warnings.push(...applyAllowlist(findings, opts.allowlist, opts.failOn, now()));
  warnings.push(...unjudged(findings, opts.failOn));
  const lines = new LineFinder(text);
  // Yarn 1 records no roots: package.json's dependencies are looked up by `name@spec`.
  const extraRoots = manifest.pairs.flatMap((p) => [p, { name: p.name, spec: `npm:${p.spec}` }]);
  const via = introducedBy(parsed, extraRoots);
  const paths = shortestPaths(parsed, findings.filter((f) => f.failing).map((f) => `${f.name}@${f.version}`), extraRoots);
  for (const f of findings) {
    const direct = via.get(`${f.name}@${f.version}`);
    if (direct) {
      f.introducedBy = direct.slice(0, INTRODUCED_MAX);
      f.introducedByCount = direct.length;
    }
    const path = paths.get(`${f.name}@${f.version}`);
    if (path) f.introducedPath = path;
    const previous = facts.facts.get(`${f.name}@${f.version}`)?.previous?.version;
    if (previous !== undefined) f.previous = previous;
    const line = lines.line(f.paths[0], f.signals.flatMap((s) => s.url ?? []));
    if (line !== undefined) f.line = line;
  }
  const failing = findings.filter((f) => f.failing).length;
  const report: Report = {
    tool: 'deepwatch',
    version: VERSION,
    generatedAt: now().toISOString(),
    lockfile: opts.lockfile,
    failOn: opts.failOn,
    failed: failing > 0,
    summary: {
      packages: pkgs.length,
      checked: registry.length,
      notChecked: other.length,
      vulnerable: findings.filter((f) => f.advisories.length > 0).length,
      flagged: findings.filter((f) => f.signals.some((s) => !s.code.startsWith('lockfile-'))).length,
      lockfileIssues: findings.filter((f) => f.signals.some((s) => s.code.startsWith('lockfile-'))).length,
      contentChecked,
      failing,
      allowed: failingAtFirst.filter((f) => !f.failing).length,
    },
    warnings,
    findings,
  };
  if (intel) {
    report.intel = {
      kev: { version: intel.kev.version, released: intel.kev.released, fetchedAt: intel.fetchedAt.kev },
      epss: {
        scoreDate: intel.epss.scoreDate,
        ...(intel.epssPast && { pastScoreDate: intel.epssPast.scoreDate }),
        fetchedAt: intel.fetchedAt.epss,
      },
    };
  }
  return report;
}

async function readLockfile(path: string): Promise<string> {
  try {
    return await readFile(path, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    throw new InputError(
      code === 'ENOENT' ? `lockfile not found: ${path}` : `cannot read ${path}: ${(err as Error).message}`,
    );
  }
}

