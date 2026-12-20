import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';

import { queryOsv } from './advisories/osv.ts';
import { InputError } from './errors.ts';
import type { HttpOptions } from './http.ts';
import { loadIntel, type Intel } from './intel/cache.ts';
import { parseNpmLockfile } from './lockfile/npm.ts';
import { buildFindings, type FailOn, type Finding } from './score.ts';
import type { LockedPackage } from './types.ts';

export interface ScanOptions {
  lockfile: string;
  failOn: FailOn;
  cacheDir: string;
  /** KEV/EPSS from the cache only. OSV is still queried. */
  offline?: boolean;
  osvUrl?: string;
  kevUrls?: string[];
  epssBaseUrl?: string;
  http?: HttpOptions;
  now?: () => Date;
}

export interface Report {
  tool: 'deepwatch';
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
    vulnerable: number;
    failing: number;
  };
  /** Data freshness; absent when no advisory had a CVE to look up. */
  intel?: {
    kev: { version: string; released: string; fetchedAt: string };
    epss: { scoreDate: string; pastScoreDate?: string; fetchedAt: string };
  };
  warnings: string[];
  findings: Finding[];
}

const NPM_LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json']);

export async function scan(opts: ScanOptions): Promise<Report> {
  const now = opts.now ?? (() => new Date());
  const pkgs = parseLockfile(opts.lockfile, await readLockfile(opts.lockfile));
  const warnings: string[] = [];

  const registry = pkgs.filter((p) => p.source === 'registry');
  const other = pkgs.filter((p) => p.source !== 'registry');
  if (other.length > 0) {
    const list = other.map((p) => `${p.name}@${p.version} (${p.source})`).join(', ');
    warnings.push(`${other.length} package(s) not from the registry were not checked: ${list}`);
  }

  const osvOptions = { ...(opts.osvUrl && { baseUrl: opts.osvUrl }), ...(opts.http && { http: opts.http }) };
  const osv = await queryOsv(registry, osvOptions);

  const cves = new Set([...osv.advisories.values()].flatMap((a) => a.cves));
  let intel: Intel | undefined;
  if (cves.size > 0) {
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

  const findings = buildFindings(registry, osv.byPackage, osv.advisories, intel, opts.failOn);
  const failing = findings.filter((f) => f.failing).length;
  const report: Report = {
    tool: 'deepwatch',
    generatedAt: now().toISOString(),
    lockfile: opts.lockfile,
    failOn: opts.failOn,
    failed: failing > 0,
    summary: {
      packages: pkgs.length,
      checked: registry.length,
      notChecked: other.length,
      vulnerable: findings.length,
      failing,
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

function parseLockfile(path: string, text: string): LockedPackage[] {
  const name = basename(path);
  if (name === 'pnpm-lock.yaml') throw new InputError('pnpm-lock.yaml is not supported yet');
  if (name === 'yarn.lock') throw new InputError('yarn.lock is not supported');
  if (!NPM_LOCKFILES.has(name) && !name.endsWith('.json')) {
    throw new InputError(`unknown lockfile type: ${name} (expected package-lock.json)`);
  }
  return parseNpmLockfile(text);
}
