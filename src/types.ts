/** Where a locked package comes from, judged by its `resolved` field. */
export type PackageSource = 'registry' | 'git' | 'file' | 'remote';

/** One unique name@version from a lockfile. */
export interface LockedPackage {
  /** Real package name (for npm aliases this is the target, not the alias). */
  name: string;
  version: string;
  source: PackageSource;
  resolved?: string;
  integrity?: string;
  /** Install paths, e.g. `node_modules/a/node_modules/b`. One per copy in the tree. */
  paths: string[];
  /** True only if every copy is dev-only. One prod copy makes the package prod. */
  dev: boolean;
  /** True only if every copy is optional. */
  optional: boolean;
  /** The lockfile says this version has preinstall/install/postinstall scripts. */
  hasInstallScript: boolean;
}
