import type { LockedPackage, PackageSource } from '../types.ts';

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
}

/**
 * Collects lockfile entries into unique name@version packages. Copies of one version
 * are merged: a single prod copy makes it prod, a single required copy makes it
 * required, and any copy with an install script marks it.
 */
export class PackageCollector {
  readonly #byId = new Map<string, LockedPackage>();

  add(e: Entry): void {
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

  list(): LockedPackage[] {
    return [...this.#byId.values()].sort(
      (a, b) => compare(a.name, b.name) || compare(a.version, b.version),
    );
  }
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
