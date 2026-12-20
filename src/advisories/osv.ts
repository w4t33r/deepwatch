import { ServiceError } from '../errors.ts';
import { fetchJson, type HttpOptions } from '../http.ts';
import { mapLimit } from '../pool.ts';
import type { Advisory, GhsaSeverity } from './types.ts';

export interface OsvOptions {
  baseUrl?: string;
  /** Queries per querybatch call. The API rejects more than 1000. */
  batchSize?: number;
  /** Parallel GET /v1/vulns/{id} calls. */
  concurrency?: number;
  http?: HttpOptions;
}

export interface OsvResult {
  /** Advisory details by id. Withdrawn advisories are left out. */
  advisories: Map<string, Advisory>;
  /** `name@version` -> advisory ids, sorted. Only packages with at least one advisory. */
  byPackage: Map<string, string[]>;
}

interface Query {
  name: string;
  version: string;
  pageToken?: string;
}

const DEFAULT_BASE = 'https://api.osv.dev';
const MAX_BATCH = 1000;
/** Guard against a server that keeps returning page tokens. */
const MAX_PAGE_ROUNDS = 20;

/**
 * Find OSV advisories for npm packages.
 *
 * querybatch answers with ids only, so details come from GET /v1/vulns/{id}, one call
 * per unique id. Pagination is per query: a result with `next_page_token` is asked
 * again with that token until no token comes back.
 */
export async function queryOsv(
  pkgs: ReadonlyArray<{ name: string; version: string }>,
  opts: OsvOptions = {},
): Promise<OsvResult> {
  const base = (opts.baseUrl ?? DEFAULT_BASE).replace(/\/+$/, '');
  const batchSize = Math.min(opts.batchSize ?? MAX_BATCH, MAX_BATCH);

  const found = new Map<string, Set<string>>();
  let pending: Query[] = [];
  for (const { name, version } of pkgs) {
    const key = `${name}@${version}`;
    if (found.has(key)) continue;
    found.set(key, new Set());
    pending.push({ name, version });
  }

  for (let round = 1; pending.length > 0; round++) {
    if (round > MAX_PAGE_ROUNDS) {
      throw new ServiceError(`OSV querybatch: still paging after ${MAX_PAGE_ROUNDS} rounds`);
    }
    const next: Query[] = [];
    for (let at = 0; at < pending.length; at += batchSize) {
      const chunk = pending.slice(at, at + batchSize);
      const results = await queryBatch(base, chunk, opts.http);
      results.forEach((result, i) => {
        const query = chunk[i] as Query;
        const ids = found.get(`${query.name}@${query.version}`) as Set<string>;
        for (const id of result.ids) ids.add(id);
        if (result.nextPageToken !== undefined) {
          next.push({ ...query, pageToken: result.nextPageToken });
        }
      });
    }
    pending = next;
  }

  const allIds = [...new Set([...found.values()].flatMap((ids) => [...ids]))].sort();
  const details = await mapLimit(allIds, opts.concurrency ?? 8, async (id) =>
    parseAdvisory(await fetchJson(`${base}/v1/vulns/${encodeURIComponent(id)}`, {}, opts.http)),
  );

  const advisories = new Map<string, Advisory>();
  for (const adv of details) {
    if (adv !== undefined) advisories.set(adv.id, adv);
  }
  const byPackage = new Map<string, string[]>();
  for (const [key, ids] of found) {
    const live = [...ids].filter((id) => advisories.has(id)).sort();
    if (live.length > 0) byPackage.set(key, live);
  }
  return { advisories, byPackage };
}

interface BatchResult {
  ids: string[];
  nextPageToken?: string;
}

async function queryBatch(
  base: string,
  chunk: readonly Query[],
  http: HttpOptions | undefined,
): Promise<BatchResult[]> {
  const body = {
    queries: chunk.map((q) => ({
      package: { name: q.name, ecosystem: 'npm' },
      version: q.version,
      ...(q.pageToken !== undefined && { page_token: q.pageToken }),
    })),
  };
  const res = await fetchJson(
    `${base}/v1/querybatch`,
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) },
    http,
  );
  const results = isObject(res) ? res['results'] : undefined;
  if (!Array.isArray(results) || results.length !== chunk.length) {
    throw new ServiceError(
      `OSV querybatch: expected ${chunk.length} results, got ${Array.isArray(results) ? results.length : 'none'}`,
    );
  }
  return results.map((r): BatchResult => {
    if (!isObject(r)) throw new ServiceError('OSV querybatch: a result is not an object');
    const vulns = r['vulns'] ?? [];
    if (!Array.isArray(vulns)) throw new ServiceError('OSV querybatch: "vulns" is not an array');
    const ids = vulns.map((v) => {
      const id = isObject(v) ? v['id'] : undefined;
      if (typeof id !== 'string') throw new ServiceError('OSV querybatch: a vuln has no id');
      return id;
    });
    const token = r['next_page_token'];
    return typeof token === 'string' && token !== '' ? { ids, nextPageToken: token } : { ids };
  });
}

const GHSA_LEVELS: ReadonlySet<string> = new Set(['LOW', 'MODERATE', 'HIGH', 'CRITICAL']);
/** CWE-506: Embedded Malicious Code. GHSA marks hijacked and malicious packages with it. */
const MALWARE_CWE = 'CWE-506';

/** Normalize an OSV record; undefined if it is withdrawn. */
export function parseAdvisory(raw: unknown): Advisory | undefined {
  if (!isObject(raw) || typeof raw['id'] !== 'string') {
    throw new ServiceError('OSV vuln: record has no id');
  }
  if (typeof raw['withdrawn'] === 'string') return undefined;
  const id = raw['id'];
  const dbSpecific = isObject(raw['database_specific']) ? raw['database_specific'] : {};

  const aliases = strings(raw['aliases']);
  const cves = [id, ...aliases].filter((a) => a.startsWith('CVE-'));
  const cwes = strings(dbSpecific['cwe_ids']);
  const level = dbSpecific['severity'];
  const cvss = (Array.isArray(raw['severity']) ? raw['severity'] : [])
    .filter(isObject)
    .map((s) => s['score'])
    .filter((s): s is string => typeof s === 'string' && s.startsWith('CVSS:'));

  const npm: Advisory['npm'] = [];
  for (const a of Array.isArray(raw['affected']) ? raw['affected'] : []) {
    if (!isObject(a) || !isObject(a['package'])) continue;
    const { ecosystem, name } = a['package'];
    if (ecosystem !== 'npm' || typeof name !== 'string') continue;
    const fixed = (Array.isArray(a['ranges']) ? a['ranges'] : [])
      .filter(isObject)
      .flatMap((r) => (Array.isArray(r['events']) ? r['events'] : []))
      .filter(isObject)
      .map((e) => e['fixed'])
      .filter((f): f is string => typeof f === 'string');
    npm.push({ name, fixed });
  }

  const adv: Advisory = {
    id,
    aliases,
    cves: [...new Set(cves)],
    cvss,
    cwes,
    malicious:
      id.startsWith('MAL-') || aliases.some((a) => a.startsWith('MAL-')) || cwes.includes(MALWARE_CWE),
    npm,
  };
  if (typeof raw['summary'] === 'string') adv.summary = raw['summary'];
  if (typeof raw['published'] === 'string') adv.published = raw['published'];
  if (typeof raw['modified'] === 'string') adv.modified = raw['modified'];
  if (typeof level === 'string' && GHSA_LEVELS.has(level)) adv.severity = level as GhsaSeverity;
  return adv;
}

/** Versions of `name` that fix this advisory, from every npm range for that package. */
export function fixedVersions(adv: Advisory, name: string): string[] {
  return [...new Set(adv.npm.filter((a) => a.name === name).flatMap((a) => a.fixed))];
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
