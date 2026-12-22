/** Environment variables, as process.env or a stand-in for tests. */
export type Env = Readonly<Record<string, string | undefined>>;

/** Stable id of a signal, for tools that read the report. */
export type SignalCode =
  | 'removed'
  | 'fresh'
  | 'new-install-script'
  | 'provenance-dropped'
  | 'size-jump'
  | 'new-dependency'
  | 'new-publisher'
  | 'provenance-source-changed'
  | 'trusted-publisher-dropped'
  | 'remote-dependency'
  | 'new-package'
  | 'bin-shadows-command'
  | 'risky-install-script'
  | 'dormant-revived'
  | 'publish-burst'
  | 'manifest-mismatch'
  | 'install-capability-added'
  | 'obfuscated-code'
  | 'risky-build-file'
  | 'runtime-capability-added'
  | 'disguised-file'
  | 'new-binary'
  | 'content-integrity-mismatch'
  | 'public-name-clash'
  | 'typosquat'
  | 'lockfile-url-mismatch'
  | 'lockfile-foreign-host'
  | 'lockfile-undeclared-url'
  | 'lockfile-name-mismatch'
  | 'lockfile-http'
  | 'lockfile-no-integrity';

/**
 * Something about a package that a takeover or a tampered lockfile tends to show,
 * with the points it adds to the package's hijack score.
 */
export interface Signal {
  code: SignalCode;
  text: string;
  points: number;
  /** For lockfile URL signals: the URL as `host/path`, to search the lockfile's history. */
  url?: string;
}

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
