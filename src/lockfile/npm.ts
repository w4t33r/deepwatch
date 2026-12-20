import { InputError } from '../errors.ts';
import type { LockedPackage, PackageSource } from '../types.ts';

/** The fields of a `packages` entry that deepwatch reads. */
interface NpmLockEntry {
  name?: unknown;
  version?: unknown;
  resolved?: unknown;
  integrity?: unknown;
  link?: unknown;
  dev?: unknown;
  optional?: unknown;
  devOptional?: unknown;
  hasInstallScript?: unknown;
}

const NODE_MODULES = 'node_modules/';

/**
 * Parse an npm `package-lock.json` (lockfileVersion 2 or 3) into unique name@version entries.
 *
 * Skipped: the root project (key ""), workspace folders (keys outside node_modules) and
 * `link: true` entries, which are symlinks to those folders. They are local code, not
 * dependencies from the registry.
 */
export function parseNpmLockfile(text: string): LockedPackage[] {
  let lock: unknown;
  try {
    lock = JSON.parse(text);
  } catch (err) {
    throw new InputError(`package-lock.json is not valid JSON: ${(err as Error).message}`);
  }
  if (!isObject(lock)) {
    throw new InputError('package-lock.json: top level is not an object');
  }

  const version = lock['lockfileVersion'];
  if (version !== 2 && version !== 3) {
    throw new InputError(
      `package-lock.json: lockfileVersion ${String(version)} is not supported (need 2 or 3; regenerate it with npm 7 or newer)`,
    );
  }
  const packages = lock['packages'];
  if (!isObject(packages)) {
    throw new InputError('package-lock.json: missing "packages" object');
  }

  const byId = new Map<string, LockedPackage>();
  for (const [path, raw] of Object.entries(packages)) {
    if (!isObject(raw)) {
      throw new InputError(`package-lock.json: entry "${path}" is not an object`);
    }
    const entry = raw as NpmLockEntry;
    const installedAs = nameFromPath(path);
    if (installedAs === undefined || entry.link === true) continue;

    const name = typeof entry.name === 'string' ? entry.name : installedAs;
    if (typeof entry.version !== 'string' || entry.version === '') {
      throw new InputError(`package-lock.json: entry "${path}" has no version`);
    }
    const resolved = typeof entry.resolved === 'string' ? entry.resolved : undefined;
    const integrity = typeof entry.integrity === 'string' ? entry.integrity : undefined;
    const dev = entry.dev === true;
    const optional = entry.optional === true || entry.devOptional === true;

    const id = `${name}@${entry.version}`;
    const seen = byId.get(id);
    if (seen) {
      seen.paths.push(path);
      seen.dev &&= dev;
      seen.optional &&= optional;
      seen.hasInstallScript ||= entry.hasInstallScript === true;
      continue;
    }
    const pkg: LockedPackage = {
      name,
      version: entry.version,
      source: sourceOf(name, entry.version, resolved),
      paths: [path],
      dev,
      optional,
      hasInstallScript: entry.hasInstallScript === true,
    };
    if (resolved !== undefined) pkg.resolved = resolved;
    if (integrity !== undefined) pkg.integrity = integrity;
    byId.set(id, pkg);
  }

  return [...byId.values()].sort(
    (a, b) => compare(a.name, b.name) || compare(a.version, b.version),
  );
}

/** `node_modules/a/node_modules/@s/b` -> `@s/b`; undefined for the root and workspace folders. */
function nameFromPath(path: string): string | undefined {
  const at = path.lastIndexOf(NODE_MODULES);
  if (at === -1) return undefined;
  const name = path.slice(at + NODE_MODULES.length);
  return name === '' ? undefined : name;
}

/**
 * Judge the source from `resolved`. A missing `resolved` means the registry: npm leaves it
 * out for registry packages with `omit-lockfile-registry-resolved`, and for bundled ones.
 * Any http(s) URL shaped like a registry tarball (`.../-/<name>-<version>.tgz`) counts as
 * the registry, so private registries and mirrors work too.
 */
function sourceOf(name: string, version: string, resolved: string | undefined): PackageSource {
  if (resolved === undefined) return 'registry';
  if (/^(git\+|git:|github:)/.test(resolved)) return 'git';
  if (resolved.startsWith('file:')) return 'file';
  try {
    const url = new URL(resolved);
    const base = name.slice(name.lastIndexOf('/') + 1);
    if (url.pathname.endsWith(`/-/${base}-${version}.tgz`)) return 'registry';
  } catch {
    // Not a URL; fall through.
  }
  return 'remote';
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
