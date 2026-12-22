import type { LockedPackage, PackageSource } from '../types.ts';
import { realName } from './spec.ts';

export interface Entry {
  name: string;
  version: string;
  source: PackageSource;
  /** Where the package sits: an install path or the lockfile key. */
  path: string;
  resolved?: string;
  integrity?: string;
  dev: boolean;
  optional: boolean;
  hasInstallScript?: boolean;
  /** Shipped inside its parent's tarball (npm `inBundle`): no URL or integrity of its own. */
  bundled?: boolean;
  /** Commands it installs, where the format records them (npm, Bun, Yarn 2+). */
  bin?: string[];
}

/** What a parser reads from a lockfile. */
export interface LockfileData {
  /** Unique name@version packages, copies merged. */
  packages: LockedPackage[];
  /** Every copy as the lockfile lists it: a tampered copy hides behind a clean one when merged. */
  entries: Entry[];
  /**
   * Dependency specs of the project itself (root and workspaces: `^1.2.0`, `npm:ms@2.0.0`, a
   * URL, ...). Specs of dependencies of dependencies are left out: only the lockfile records
   * them, so whoever edits the lockfile could add one.
   */
  specs: Set<string>;
  /** Names of the project's own dependencies (the real names behind npm aliases). */
  directNames: Set<string>;
  /**
   * What the lockfile installs for each dependency of the project: the name and spec the
   * project asks for, and the `Entry.path` it gets. Empty for Yarn 1, which
   * records no roots: there the tarball URL must name the package.
   */
  direct: DirectEntry[];
  /** Who depends on whom, by `Entry.path`; absent when the lockfile gives no graph. */
  graph?: DepGraphData;
}

export interface DirectEntry {
  name: string;
  spec: string;
  to: string;
}

/** A lockfile's dependency graph between entries, by `Entry.path`. */
export interface DepGraphData {
  /** Entries the project depends on directly (lockfile roots and workspaces). */
  roots: string[];
  /** An entry (or workspace folder) to the entries it depends on. */
  edges: Map<string, string[]>;
  /**
   * `name@spec` -> entry, for formats whose roots come from package.json (Yarn 1 records
   * none of its own): the caller adds those roots.
   */
  bySpec?: Map<string, string>;
}

/**
 * Collects lockfile entries into unique name@version packages. Copies of one version
 * are merged: a single prod copy makes it prod, a single required copy makes it
 * required, and any copy with an install script marks it.
 */
export class PackageCollector {
  readonly #byId = new Map<string, LockedPackage>();
  readonly #entries: Entry[] = [];
  readonly #specs = new Set<string>();
  readonly #direct = new Set<string>();
  readonly #directEntries: DirectEntry[] = [];
  #graph: DepGraphData | undefined;

  /** Set the dependency graph, once the parser has read every entry. */
  graph(graph: DepGraphData): void {
    this.#graph = graph;
  }

  add(e: Entry): void {
    this.#entries.push(e);
    const id = `${e.name}@${e.version}`;
    const seen = this.#byId.get(id);
    if (seen) {
      if (!seen.paths.includes(e.path)) seen.paths.push(e.path);
      seen.dev &&= e.dev;
      seen.optional &&= e.optional;
      seen.hasInstallScript ||= e.hasInstallScript === true;
      seen.resolved ??= e.resolved;
      seen.integrity ??= e.integrity;
      return;
    }
    const pkg: LockedPackage = {
      name: e.name,
      version: e.version,
      source: e.source,
      paths: [e.path],
      dev: e.dev,
      optional: e.optional,
      hasInstallScript: e.hasInstallScript === true,
    };
    if (e.resolved !== undefined) pkg.resolved = e.resolved;
    if (e.integrity !== undefined) pkg.integrity = e.integrity;
    this.#byId.set(id, pkg);
  }

  /** Record a dependency spec as written in a package.json; anything but a string is ignored. */
  spec(spec: unknown): void {
    if (typeof spec === 'string' && spec !== '') this.#specs.add(spec);
  }

  /** Record a direct dependency of the project by the name it is declared under. */
  direct(name: string, spec?: unknown): void {
    if (name === '') return;
    this.#direct.add(typeof spec === 'string' ? realName(name, spec) : name);
  }

  /** Record which entry a dependency of the project gets. */
  directEntry(name: string, spec: unknown, to: string | undefined): void {
    if (typeof spec === 'string' && to !== undefined) this.#directEntries.push({ name, spec, to });
  }

  /** Record every entry of a `{ name: spec }` dependency map of the project itself. */
  specsOf(deps: unknown): void {
    if (typeof deps !== 'object' || deps === null || Array.isArray(deps)) return;
    for (const [name, spec] of Object.entries(deps)) {
      this.spec(spec);
      this.direct(name, spec);
    }
  }

  list(): LockedPackage[] {
    return [...this.#byId.values()].sort(
      (a, b) => compare(a.name, b.name) || compare(a.version, b.version),
    );
  }

  data(): LockfileData {
    return {
      packages: this.list(),
      entries: [...this.#entries],
      specs: new Set(this.#specs),
      directNames: new Set(this.#direct),
      direct: [...this.#directEntries],
      ...(this.#graph && { graph: this.#graph }),
    };
  }
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
