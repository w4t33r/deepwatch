import { readFile } from 'node:fs/promises';

import { InputError } from './errors.ts';
import { splitNameSpec } from './lockfile/spec.ts';
import { compareVersions } from './semver.ts';
import { isFailing, remaining, type Allowed, type FailOn, type Finding } from './score.ts';
import { clean } from './text.ts';
import type { SignalCode } from './types.ts';

/**
 * Accepted risk (`--allowlist <file>`): findings a team looked at and lives with for now.
 *
 *   { "allow": [{ "package": "lodash@4.17.20", "ids": ["GHSA-35jh-r3h4-6jhm"],
 *                 "reason": "template() is not used", "expires": "2027-03-01" }] }
 *
 * An entry is as narrow as it can be: one exact version, the advisories (or CVEs) and
 * signal codes it is about, a reason and a last day. Anything new about the same version
 * still fails. What is allowed stays in the report with its reason; only the verdict
 * leaves it out. The file is read only when asked for: a repository must not be able to
 * bring its own.
 */
export interface AllowEntry {
  /** `name@version`, exact. */
  package: string;
  /** Advisory ids, CVEs and signal codes. */
  ids: string[];
  reason: string;
  /** The last day it holds, `YYYY-MM-DD` in UTC. */
  expires: string;
  /** For a signal about a lockfile URL: that URL, so that another one is not allowed. */
  url?: string;
}

const KEYS = new Set(['package', 'ids', 'reason', 'expires', 'url']);
/** npm took the version down: that is malware, or a version nobody can install. */
const NEVER: ReadonlySet<SignalCode> = new Set(['removed']);

export async function loadAllowlist(path: string): Promise<AllowEntry[]> {
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch (err) {
    throw new InputError(`cannot read the allowlist ${path}: ${(err as Error).message}`);
  }
  return parseAllowlist(text, path);
}

/** Strict: a typo in this file must not quietly allow more, or less, than was meant. */
export function parseAllowlist(text: string, path: string): AllowEntry[] {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (err) {
    throw new InputError(`${path} is not valid JSON: ${(err as Error).message}`);
  }
  if (!isObject(doc) || !Array.isArray(doc['allow']) || Object.keys(doc).some((k) => k !== 'allow')) {
    throw new InputError(`${path} must be an object with one key, "allow", a list`);
  }
  return doc['allow'].map((raw: unknown, i) => {
    const bad = (what: string) => new InputError(`${path}: allow[${i}]: ${what}`);
    if (!isObject(raw)) throw bad('must be an object');
    const unknown = Object.keys(raw).find((k) => !KEYS.has(k));
    if (unknown !== undefined) throw bad(`unknown key "${unknown}"`);
    const { package: pkg, ids, reason, expires, url } = raw;
    const version = typeof pkg === 'string' ? splitNameSpec(pkg)?.spec : undefined;
    if (typeof pkg !== 'string' || version === undefined || compareVersions(version, version) === undefined) {
      throw bad('"package" must be name@version with an exact version');
    }
    if (!Array.isArray(ids) || ids.length === 0 || !ids.every((id) => typeof id === 'string' && id.trim() !== '')) {
      throw bad('"ids" must list advisory ids, CVEs or signal codes');
    }
    if (typeof reason !== 'string' || reason.trim() === '') throw bad('"reason" must say why');
    if (typeof expires !== 'string' || !isDay(expires)) throw bad('"expires" must be a date, YYYY-MM-DD');
    if (url !== undefined && typeof url !== 'string') throw bad('"url" must be a string');
    return { package: pkg, ids: ids as string[], reason, expires, ...(url !== undefined && { url }) };
  });
}

/**
 * Mark what `entries` allow in `findings` and judge each again without it. Returns
 * warnings: entries that expired, match nothing, or ask for what cannot be allowed.
 */
export function applyAllowlist(findings: readonly Finding[], entries: readonly AllowEntry[], failOn: FailOn, now: Date): string[] {
  const warnings: string[] = [];
  const today = now.toISOString().slice(0, 10);
  const byId = new Map(findings.map((f) => [`${f.name}@${f.version}`, f]));
  for (const entry of entries) {
    const about = `allowlist: ${clean(entry.package, 80)}`;
    if (entry.expires < today) {
      warnings.push(`${about}: expired on ${entry.expires}, no longer applied`);
      continue;
    }
    const f = byId.get(entry.package);
    const { reason, expires } = entry;
    for (const id of entry.ids) {
      const what = `${about}: ${clean(id, 60)}`;
      const advisories = f?.advisories.filter((a) => a.id === id || a.cves.includes(id)) ?? [];
      const signals = f?.signals.filter((s) => s.code === id) ?? [];
      if (!f || advisories.length + signals.length === 0) {
        warnings.push(`${what} matches nothing now: remove it from the allowlist`);
        continue;
      }
      if (advisories.some((a) => a.malicious) || signals.some((s) => NEVER.has(s.code))) {
        warnings.push(`${what} is malware or a removed version, which cannot be allowed`);
        continue;
      }
      const same = signals.filter((s) => s.url === undefined || s.url === entry.url);
      const other = signals.find((s) => !same.includes(s));
      if (other) warnings.push(`${what} is about ${clean(other.url ?? '', 120)}: to allow it, set "url" to exactly that`);
      const allowed: Allowed[] = [
        ...advisories.map((a) => ({ id: a.id, reason, expires })),
        ...same.map((s) => ({ id: s.code, reason, expires, ...(s.url !== undefined && { url: s.url }) })),
      ];
      if (allowed.length > 0) f.allowed = [...(f.allowed ?? []), ...allowed];
    }
    if (f?.allowed) f.failing = isFailing(remaining(f), failOn);
  }
  return warnings;
}

function isDay(text: string): boolean {
  const at = /^\d{4}-\d\d-\d\d$/.test(text) ? Date.parse(`${text}T00:00:00Z`) : NaN;
  return !Number.isNaN(at) && new Date(at).toISOString().startsWith(text);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
