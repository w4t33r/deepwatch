import { InputError } from '../errors.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { binCommands } from './bin.ts';
import { PackageCollector, type DepGraphData, type LockfileData } from './collect.ts';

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
  inBundle?: unknown;
  bin?: unknown;
}

const NODE_MODULES = 'node_modules/';
/** Fields of a `packages` entry that hold `{ name: spec }` maps from its package.json. */
const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const;

/**
 * Parse an npm `package-lock.json` (lockfileVersion 2 or 3) into unique name@version entries.
 *
 * Skipped: the root project (key ""), workspace folders (keys outside node_modules) and
 * `link: true` entries, which are symlinks to those folders. They are local code, not
 * dependencies from the registry.
 */
export function parseNpmLockfile(text: string): LockedPackage[] {
  return readNpmLockfile(text).packages;
}

/** The packages, every copy of each, and the project's dependency specs, from an npm lockfile. */
export function readNpmLockfile(text: string): LockfileData {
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

  const out = new PackageCollector();
  out.graph(npmGraph(packages, out));
  for (const [path, raw] of Object.entries(packages)) {
    if (!isObject(raw)) {
      throw new InputError(`package-lock.json: entry "${path}" is not an object`);
    }
    const entry = raw as NpmLockEntry;
    const installedAs = nameFromPath(path);
    if (installedAs === undefined) {
      // The root and workspace folders: the project's own package.json files. npm ci checks
      // them against package.json; the specs of dependencies below them it cannot check.
      for (const field of DEP_FIELDS) out.specsOf(raw[field]);
      continue;
    }
    if (entry.link === true) continue;

    const name = typeof entry.name === 'string' ? entry.name : installedAs;
    if (typeof entry.version !== 'string' || entry.version === '') {
      throw new InputError(`package-lock.json: entry "${path}" has no version`);
    }
    const resolved = typeof entry.resolved === 'string' ? entry.resolved : undefined;
    const integrity = typeof entry.integrity === 'string' ? entry.integrity : undefined;
    const bin = binCommands(name, entry.bin);
    out.add({
      name,
      version: entry.version,
      source: sourceOf(name, entry.version, resolved),
      path,
      dev: entry.dev === true,
      optional: entry.optional === true || entry.devOptional === true,
      hasInstallScript: entry.hasInstallScript === true,
      ...(resolved !== undefined && { resolved }),
      ...(integrity !== undefined && { integrity }),
      ...(entry.inBundle === true && { bundled: true }),
      ...(bin.length > 0 && { bin }),
    });
  }
  return out.data();
}

/**
 * The graph by install path, resolved the way Node finds a module: `node_modules/<dep>`
 * below the dependent, then below each folder above it. A workspace link points to its
 * folder; the root's and the workspace folders' dependencies are the roots.
 */
function npmGraph(packages: Record<string, unknown>, out: PackageCollector): DepGraphData {
  const edges = new Map<string, string[]>();
  const roots: string[] = [];
  const resolve = (from: string, name: string): string | undefined => {
    let dir = from;
    for (;;) {
      const candidate = `${dir === '' ? '' : `${dir}/`}${NODE_MODULES}${name}`;
      if (candidate in packages) return candidate;
      if (dir === '') return undefined;
      const at = dir.lastIndexOf(`/${NODE_MODULES}`);
      // Up one level: `a/node_modules/b` -> `a`; `node_modules/a` or a workspace folder -> the root.
      dir = at !== -1 ? dir.slice(0, at) : '';
    }
  };
  for (const [path, raw] of Object.entries(packages)) {
    if (!isObject(raw)) continue;
    if (raw['link'] === true && typeof raw['resolved'] === 'string') {
      edges.set(path, [raw['resolved']]);
      continue;
    }
    const own = nameFromPath(path) === undefined;
    const fields = own ? DEP_FIELDS : DEP_FIELDS.filter((f) => f !== 'devDependencies');
    const deps = fields.flatMap((f) => (isObject(raw[f]) ? Object.keys(raw[f]) : []));
    const found = [...new Set(deps)].flatMap((name) => resolve(path, name) ?? []);
    edges.set(path, found);
    if (!own) continue;
    roots.push(...found);
    for (const field of fields) {
      for (const [name, spec] of Object.entries(isObject(raw[field]) ? raw[field] : {})) {
        out.directEntry(name, spec, resolve(path, name));
      }
    }
  }
  return { roots: [...new Set(roots)], edges };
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
