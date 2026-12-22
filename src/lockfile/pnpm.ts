import { InputError } from '../errors.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { PackageCollector, type LockfileData } from './collect.ts';
import { classify } from './graph.ts';
import { splitNameSpec } from './spec.ts';
import { parseYamlDocuments, type YamlValue } from './yaml.ts';

type Obj = { [key: string]: YamlValue };

/**
 * Parse `pnpm-lock.yaml`: lockfileVersion 9 (pnpm 9 and later) and 6 (pnpm 8).
 *
 * v9 does not mark dev or optional per package, so both are derived by walking the
 * graph from the importers through `snapshots`. v6 records `dev` and `optional` on each
 * package (`dev` absent means both dev and prod). Workspace links are local code and
 * are skipped. `requiresBuild` is not read as an install script: pnpm 8 also sets it on
 * every platform-specific optional binary; the registry check looks at real scripts.
 *
 * pnpm 11 and later may put two documents in the file: first the "env" lockfile with
 * pnpm itself (`packageManagerDependencies`) and `configDependencies`, then the
 * project's. Both are scanned: CI downloads and runs the env packages first of all.
 */
export function parsePnpmLockfile(text: string): LockedPackage[] {
  return readPnpmLockfile(text).packages;
}

/** The packages, every copy of each, and the project's dependency specs, from a pnpm lockfile. */
export function readPnpmLockfile(text: string): LockfileData {
  const docs = parseYamlDocuments(text, 'pnpm-lock.yaml');
  if (docs.length === 0) throw new InputError('pnpm-lock.yaml is empty');
  const out = new PackageCollector();
  for (const doc of docs) {
    if (!isObj(doc)) throw new InputError('pnpm-lock.yaml: top level is not a mapping');
    const version = String(doc['lockfileVersion'] ?? '');
    const major = Number.parseInt(version, 10);
    if (major === 9) parseV9(doc, out);
    else if (major === 6) parseV6(doc, out);
    else {
      throw new InputError(
        `pnpm-lock.yaml: lockfileVersion "${version}" is not supported (need 6.x or 9.x; regenerate it with pnpm 8 or newer)`,
      );
    }
    collectSpecs(doc, out);
  }
  return out.data();
}

const IMPORTER_FIELDS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'configDependencies',
  'packageManagerDependencies',
] as const;

/**
 * The project's dependency specs: each importer's `specifier` (v6 keeps a single project's
 * at the top level) and the overrides. A frozen install checks them against package.json;
 * the dependency maps of `snapshots` and `packages` nothing checks, so they are not read.
 */
function collectSpecs(doc: Obj, out: PackageCollector): void {
  const importers = isObj(doc['importers']) ? Object.values(doc['importers']) : [];
  for (const spec of Object.values(isObj(doc['overrides']) ? doc['overrides'] : {})) out.spec(spec);
  for (const importer of [doc, ...importers]) {
    if (!isObj(importer)) continue;
    const specifiers = importer['specifiers'];
    for (const field of IMPORTER_FIELDS) {
      const deps = importer[field];
      if (!isObj(deps)) continue;
      for (const [name, dep] of Object.entries(deps)) {
        // Not `version`: pnpm does not check it, so an edited lockfile can say anything there.
        const written = isObj(dep) ? dep['specifier'] : isObj(specifiers) ? specifiers[name] : undefined;
        const spec = catalogSpec(doc, name, written);
        out.spec(spec);
        out.direct(name, spec);
        const ref = isObj(dep) ? dep['version'] : dep;
        const node = typeof ref === 'string' ? nodeId(name, ref.replace(/^\//, '')) : undefined;
        out.directEntry(name, spec, node === undefined ? undefined : stripPeers(node));
      }
    }
  }
}

/** The spec behind `catalog:` or `catalog:<name>`, which the lockfile's catalogs repeat. */
function catalogSpec(doc: Obj, name: string, spec: YamlValue | undefined): YamlValue | undefined {
  if (typeof spec !== 'string' || !spec.startsWith('catalog:')) return spec;
  const catalogs = isObj(doc['catalogs']) ? doc['catalogs'] : {};
  const catalog = catalogs[spec.slice('catalog:'.length).trim() || 'default'];
  const entry = isObj(catalog) ? catalog[name] : undefined;
  return isObj(entry) ? entry['specifier'] : spec;
}

function parseV9(doc: Obj, out: PackageCollector): void {
  const packages = obj(doc['packages'], 'packages');
  const snapshots = isObj(doc['snapshots']) ? doc['snapshots'] : {};
  const importers = isObj(doc['importers']) ? doc['importers'] : {};

  const roots = { prod: [] as string[], dev: [] as string[], optional: [] as string[] };
  for (const importer of Object.values(importers)) {
    if (!isObj(importer)) continue;
    const add = (field: string, into: string[]) => {
      const deps = isObj(importer[field]) ? importer[field] : {};
      for (const [name, dep] of Object.entries(deps)) {
        const ref = isObj(dep) ? dep['version'] : dep;
        const node = typeof ref === 'string' ? nodeId(name, ref) : undefined;
        if (node) into.push(node);
      }
    };
    add('dependencies', roots.prod);
    add('configDependencies', roots.prod);
    add('packageManagerDependencies', roots.prod);
    add('devDependencies', roots.dev);
    add('optionalDependencies', roots.optional);
  }
  const edges = (node: string) => {
    const snap = snapshots[node];
    const pick = (field: string) =>
      isObj(snap) && isObj(snap[field])
        ? Object.entries(snap[field]).flatMap(([n, v]) => {
            const id = typeof v === 'string' ? nodeId(n, v) : undefined;
            return id ? [id] : [];
          })
        : [];
    return { deps: pick('dependencies'), optional: pick('optionalDependencies') };
  };

  // Without snapshots (an unusual lockfile) every package is reported as prod.
  const nodes = Object.keys(snapshots).length > 0 ? Object.keys(snapshots) : Object.keys(packages);
  const reach = classify({ roots, edges }, nodes);
  // Entries are keyed without peer suffixes: so is the graph.
  const graphEdges = new Map<string, string[]>();
  for (const node of nodes) {
    const e = edges(node);
    const key = stripPeers(node);
    graphEdges.set(key, [...new Set([...(graphEdges.get(key) ?? []), ...[...e.deps, ...e.optional].map(stripPeers)])]);
  }
  out.graph({
    roots: [...new Set([...roots.prod, ...roots.dev, ...roots.optional].map(stripPeers))],
    edges: graphEdges,
  });
  for (const node of nodes) {
    const key = stripPeers(node);
    const info = packages[key];
    if (!isObj(info)) throw new InputError(`pnpm-lock.yaml: snapshot "${node}" has no packages entry`);
    const r = reach.get(node) ?? { dev: false, optional: false };
    addPackage(out, key, info, r.dev, r.optional);
  }
}

function parseV6(doc: Obj, out: PackageCollector): void {
  const packages = obj(doc['packages'], 'packages');
  const ref = (name: string, dep: YamlValue | undefined) => {
    const v = isObj(dep) ? dep['version'] : dep;
    const id = typeof v === 'string' ? nodeId(name, v.replace(/^\//, '')) : undefined;
    return id === undefined ? undefined : stripPeers(id);
  };
  const graphEdges = new Map<string, string[]>();
  for (const [key, info] of Object.entries(packages)) {
    if (!isObj(info)) continue;
    const deps = [info['dependencies'], info['optionalDependencies']].flatMap((d) =>
      isObj(d) ? Object.entries(d).flatMap(([n, v]) => ref(n, v) ?? []) : [],
    );
    graphEdges.set(stripPeers(key.replace(/^\//, '')), deps);
  }
  const roots: string[] = [];
  const importers = isObj(doc['importers']) ? Object.values(doc['importers']) : [];
  for (const importer of [doc, ...importers]) {
    if (!isObj(importer)) continue;
    for (const field of IMPORTER_FIELDS) {
      const deps = importer[field];
      if (!isObj(deps)) continue;
      for (const [n, v] of Object.entries(deps)) {
        const node = ref(n, v);
        if (node !== undefined) roots.push(node);
      }
    }
  }
  out.graph({ roots: [...new Set(roots)], edges: graphEdges });
  for (const [key, info] of Object.entries(packages)) {
    if (!isObj(info)) throw new InputError(`pnpm-lock.yaml: package "${key}" is not a mapping`);
    addPackage(out, stripPeers(key.replace(/^\//, '')), info, info['dev'] === true, info['optional'] === true);
  }
}

function addPackage(out: PackageCollector, key: string, info: Obj, dev: boolean, optional: boolean): void {
  const resolution = isObj(info['resolution']) ? info['resolution'] : {};
  const fromKey = splitNameSpec(key);
  const name = typeof info['name'] === 'string' ? info['name'] : fromKey?.name;
  const version = typeof info['version'] === 'string' ? info['version'] : fromKey?.spec;
  if (!name || !version) throw new InputError(`pnpm-lock.yaml: cannot tell name and version of "${key}"`);

  const tarball = typeof resolution['tarball'] === 'string' ? resolution['tarball'] : undefined;
  const source = sourceOf(resolution, tarball, name, version);
  out.add({
    name,
    version,
    source,
    path: key,
    dev,
    optional,
    ...(tarball && { resolved: tarball }),
    ...(!tarball && typeof resolution['repo'] === 'string' && { resolved: resolution['repo'] }),
    ...(typeof resolution['integrity'] === 'string' && { integrity: resolution['integrity'] }),
  });
}

function sourceOf(resolution: Obj, tarball: string | undefined, name: string, version: string): PackageSource {
  if (resolution['gitHosted'] === true || resolution['type'] === 'git' || typeof resolution['repo'] === 'string') {
    return 'git';
  }
  if (typeof resolution['directory'] === 'string') return 'file';
  if (tarball === undefined) return 'registry';
  if (tarball.startsWith('file:')) return 'file';
  if (/^https:\/\/codeload\.github\.com\//.test(tarball)) return 'git';
  const base = name.slice(name.lastIndexOf('/') + 1);
  return tarball.endsWith(`/-/${base}-${version}.tgz`) ? 'registry' : 'remote';
}

/**
 * A dependency reference to a snapshot key: `4.3.4(peer@1.0.0)` -> `name@4.3.4(peer@1.0.0)`,
 * an alias `ms@2.0.0` as is, a URL -> `name@url`; `link:` (workspace) has no node.
 */
function nodeId(name: string, ref: string): string | undefined {
  if (ref.startsWith('link:')) return undefined;
  const base = stripPeers(ref);
  if (/^[a-z][a-z0-9+.-]*:/i.test(base)) return `${name}@${ref}`;
  return base.includes('@') ? ref : `${name}@${ref}`;
}

/** `debug@4.3.4(supports-color@7.2.0)` -> `debug@4.3.4`. */
function stripPeers(key: string): string {
  const at = key.indexOf('(');
  return at === -1 ? key : key.slice(0, at);
}

function obj(value: YamlValue | undefined, field: string): Obj {
  if (value === null || value === undefined) return {};
  if (!isObj(value)) throw new InputError(`pnpm-lock.yaml: "${field}" is not a mapping`);
  return value;
}

function isObj(value: YamlValue | undefined): value is Obj {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

