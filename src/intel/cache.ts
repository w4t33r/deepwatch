import { access, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';

import { InputError, ServiceError } from '../errors.ts';
import { fetchBytes, type HttpOptions } from '../http.ts';
import { parseEpssCsv, type EpssTable } from './epss.ts';
import { parseKev, type KevCatalog } from './kev.ts';

export interface IntelOptions {
  cacheDir: string;
  /** Never touch the network; a missing cache is an InputError. */
  offline?: boolean;
  /** Re-download when the cache is older than this. Default 24 h. */
  maxAgeMs?: number;
  /** Download even when the cache is fresh (the `update` command). */
  force?: boolean;
  now?: () => Date;
  http?: HttpOptions;
  /** Tried in order; the first that works wins. */
  kevUrls?: string[];
  epssBaseUrl?: string;
}

export interface Intel {
  kev: KevCatalog;
  epss: EpssTable;
  /** Scores from ~30 days before `epss`, for the trend. Absent if it could not be fetched. */
  epssPast?: EpssTable;
  /** When each source was downloaded (ISO). */
  fetchedAt: { kev: string; epss: string };
  /** Which sources this call downloaded (false: served from the cache). */
  downloaded: { kev: boolean; epss: boolean };
  /** Non-fatal problems: stale cache used, trend unavailable. Goes into the report. */
  warnings: string[];
}

export const DEFAULT_KEV_URLS = [
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
];
export const DEFAULT_EPSS_BASE = 'https://epss.empiricalsecurity.com';

const FILES = {
  kev: 'kev.json',
  epss: 'epss-current.csv.gz',
  epssPast: 'epss-past.csv.gz',
  meta: 'meta.json',
};
const DAY_MS = 86_400_000;
const TREND_DAYS = 30;
/** The archive skips a day now and then; step back this many days on a 404. */
const PAST_FALLBACK_DAYS = 3;
const BULK_TIMEOUT_MS = 120_000;

interface Meta {
  kev?: { fetchedAt: string };
  epss?: { fetchedAt: string };
}

/**
 * Load the KEV catalog and EPSS scores (current and ~30 days back) through a disk cache.
 *
 * Online: a source is downloaded when its cache is missing, older than `maxAgeMs`, or
 * `force` is set. A failed download falls back to the cache with a warning; with no
 * cache it is a ServiceError. Downloads are validated before they replace the cache,
 * and written to a temp file first, so a broken download never corrupts it.
 *
 * Offline: only the cache is read. A stale cache is used with a warning.
 */
export async function loadIntel(cves: ReadonlySet<string>, opts: IntelOptions): Promise<Intel> {
  const now = (opts.now ?? (() => new Date()))();
  const maxAgeMs = opts.maxAgeMs ?? DAY_MS;
  const http: HttpOptions = { timeoutMs: BULK_TIMEOUT_MS, ...opts.http };
  const warnings: string[] = [];
  const meta = await readMeta(opts.cacheDir, warnings);
  await mkdir(opts.cacheDir, { recursive: true });

  const needsDownload = async (fetchedAt: string | undefined, file: string): Promise<boolean> =>
    !opts.offline &&
    (opts.force === true ||
      isStale(fetchedAt, now, maxAgeMs) ||
      !(await exists(join(opts.cacheDir, file))));

  const [kevDownload, epssDownload] = await Promise.all([
    needsDownload(meta.kev?.fetchedAt, FILES.kev),
    needsDownload(meta.epss?.fetchedAt, FILES.epss),
  ]);
  const [kev, epss] = await Promise.all([
    loadSource('KEV', meta.kev?.fetchedAt, kevDownload, {
      download: () => downloadKev(opts.kevUrls ?? DEFAULT_KEV_URLS, http),
      save: async (bytes) => writeAtomic(join(opts.cacheDir, FILES.kev), bytes),
      fromCache: () => readCached(opts.cacheDir, FILES.kev, opts.offline),
      warnings,
    }),
    loadSource('EPSS', meta.epss?.fetchedAt, epssDownload, {
      download: () => downloadEpss(opts.epssBaseUrl ?? DEFAULT_EPSS_BASE, http, warnings),
      save: async (files) => {
        await writeAtomic(join(opts.cacheDir, FILES.epss), files.current);
        if (files.past) await writeAtomic(join(opts.cacheDir, FILES.epssPast), files.past);
        else await rm(join(opts.cacheDir, FILES.epssPast), { force: true });
      },
      fromCache: async () => ({
        current: await readCached(opts.cacheDir, FILES.epss, opts.offline),
        past: await readOptional(join(opts.cacheDir, FILES.epssPast)),
      }),
      warnings,
    }),
  ]);

  if (kev.downloaded) meta.kev = { fetchedAt: now.toISOString() };
  if (epss.downloaded) meta.epss = { fetchedAt: now.toISOString() };
  if (kev.downloaded || epss.downloaded) {
    await writeAtomic(join(opts.cacheDir, FILES.meta), JSON.stringify(meta, null, 2));
  }
  for (const [label, at] of [
    ['KEV', meta.kev?.fetchedAt],
    ['EPSS', meta.epss?.fetchedAt],
  ] as const) {
    if (opts.offline && isStale(at, now, maxAgeMs)) {
      warnings.push(`${label} cache is from ${at ?? 'an unknown time'}, older than the max age`);
    }
  }

  const epssFiles = epss.value;
  const intel: Intel = {
    kev: parseKev(decode(kev.value)),
    epss: parseEpssCsv(gunzipText(epssFiles.current), cves),
    fetchedAt: { kev: meta.kev?.fetchedAt ?? 'unknown', epss: meta.epss?.fetchedAt ?? 'unknown' },
    downloaded: { kev: kev.downloaded, epss: epss.downloaded },
    warnings,
  };
  if (epssFiles.past) intel.epssPast = parseEpssCsv(gunzipText(epssFiles.past), cves);
  else warnings.push('EPSS 30-day trend unavailable: no past scores');
  return intel;
}

interface SourceSteps<D> {
  download: () => Promise<D>;
  save: (data: D) => Promise<void>;
  fromCache: () => Promise<D>;
  warnings: string[];
}

/** Download-or-cache for one source. Returns the raw data and whether it was downloaded. */
async function loadSource<D>(
  label: string,
  fetchedAt: string | undefined,
  download: boolean,
  steps: SourceSteps<D>,
): Promise<{ value: D; downloaded: boolean }> {
  if (download) {
    try {
      const data = await steps.download();
      await steps.save(data);
      return { value: data, downloaded: true };
    } catch (err) {
      if (!(err instanceof ServiceError) || fetchedAt === undefined) throw err;
      steps.warnings.push(
        `${label} download failed (${err.message}); using the cache from ${fetchedAt}`,
      );
    }
  }
  return { value: await steps.fromCache(), downloaded: false };
}

/** The raw catalog bytes, validated by parsing. */
async function downloadKev(urls: string[], http: HttpOptions): Promise<Uint8Array> {
  const errors: string[] = [];
  for (const url of urls) {
    try {
      const bytes = await fetchBytes(url, http);
      parseKev(decode(bytes));
      return bytes;
    } catch (err) {
      if (!(err instanceof ServiceError)) throw err;
      errors.push(err.message);
    }
  }
  throw new ServiceError(`KEV: every source failed: ${errors.join('; ')}`);
}

async function downloadEpss(
  base: string,
  http: HttpOptions,
  warnings: string[],
): Promise<{ current: Uint8Array; past?: Uint8Array }> {
  const current = await fetchBytes(`${base}/epss_scores-current.csv.gz`, http);
  const { scoreDate } = parseEpssCsv(gunzipText(current), new Set());

  const target = Date.parse(`${scoreDate}T00:00:00Z`) - TREND_DAYS * DAY_MS;
  for (let back = 0; back <= PAST_FALLBACK_DAYS; back++) {
    const day = new Date(target - back * DAY_MS).toISOString().slice(0, 10);
    try {
      const past = await fetchBytes(`${base}/epss_scores-${day}.csv.gz`, http);
      parseEpssCsv(gunzipText(past), new Set());
      return { current, past };
    } catch (err) {
      if (!(err instanceof ServiceError)) throw err;
      if (err.status !== 404) {
        warnings.push(`EPSS past scores for ${day} failed: ${err.message}`);
        break;
      }
    }
  }
  return { current };
}

async function readMeta(dir: string, warnings: string[]): Promise<Meta> {
  const text = await readOptional(join(dir, FILES.meta));
  if (!text) return {};
  try {
    const meta = JSON.parse(decode(text)) as Meta;
    return typeof meta === 'object' && meta !== null ? meta : {};
  } catch {
    warnings.push('cache meta.json is corrupt; treating the cache as stale');
    return {};
  }
}

async function readCached(dir: string, file: string, offline?: boolean): Promise<Uint8Array> {
  const bytes = await readOptional(join(dir, file));
  if (bytes) return bytes;
  throw new InputError(
    offline
      ? `offline mode: ${file} is not in the cache at ${dir}; run "deepwatch update" first`
      : `${file} is missing from the cache at ${dir}`,
  );
}

async function readOptional(path: string): Promise<Uint8Array | undefined> {
  try {
    return new Uint8Array(await readFile(path));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw new InputError(`cannot read ${path}: ${(err as Error).message}`);
  }
}

async function exists(path: string): Promise<boolean> {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

async function writeAtomic(path: string, data: string | Uint8Array): Promise<void> {
  const tmp = `${path}.${process.pid}.tmp`;
  await writeFile(tmp, data);
  await rename(tmp, path);
}

function isStale(fetchedAt: string | undefined, now: Date, maxAgeMs: number): boolean {
  const at = fetchedAt === undefined ? NaN : Date.parse(fetchedAt);
  return Number.isNaN(at) || now.getTime() - at >= maxAgeMs;
}

function gunzipText(bytes: Uint8Array): string {
  try {
    return gunzipSync(bytes).toString('utf8');
  } catch (err) {
    throw new ServiceError(`EPSS file is not valid gzip: ${(err as Error).message}`);
  }
}

function decode(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}
