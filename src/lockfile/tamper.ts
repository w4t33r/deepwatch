import { glob, readFile } from 'node:fs/promises';
import { dirname, isAbsolute, join } from 'node:path';

import { InputError } from '../errors.ts';
import { clean } from '../text.ts';
import type { Env, Signal, SignalCode } from '../types.ts';
import type { DirectEntry, Entry } from './collect.ts';
import { isRegistrySpec, realName, repoKey, tarballPath } from './spec.ts';

/**
 * Lockfile tampering: entries that make the package manager fetch something other than
 * what the project asked for. A pull request can change a `resolved` URL in a lockfile
 * that nobody reads; these checks look at every copy of every package, offline.
 */

export const LOCKFILE_POINTS = {
  urlMismatch: 60,
  foreignHost: 60,
  undeclaredUrl: 60,
  nameMismatch: 60,
  http: 30,
  noIntegrity: 20,
} as const;

/** npmjs and its Yarn 1 alias. Their tarball URLs always have the standard shape. */
export const DEFAULT_REGISTRIES: readonly string[] = [
  'https://registry.npmjs.org/',
  'https://registry.yarnpkg.com/',
];

/** The codes that say a URL in the lockfile is not what it should be. */
const URL_CODES: ReadonlySet<SignalCode> = new Set([
  'lockfile-url-mismatch',
  'lockfile-foreign-host',
  'lockfile-undeclared-url',
  'lockfile-name-mismatch',
]);

interface Registry {
  /** `host/path/`, without the scheme: http and https copies of a URL match the same registry. */
  key: string;
  /** Configured over plain http: its URLs are not flagged for http again. */
  http: boolean;
  /** npmjs or yarnpkg: a tarball path must have exactly the standard shape. */
  strict: boolean;
}

/**
 * Signals for lockfile entries, by `name@version`. `specs` are the project's own
 * dependency specs (a URL there is one the project asked for); `registries` are base URLs
 * of the registries tarballs may come from (DEFAULT_REGISTRIES and configured ones).
 *
 * - a URL on a registry that does not name this package and version: `lockfile-url-mismatch`
 *   (`registry.npmjs.org/@evil/lodash/-/lodash-4.17.21.tgz` for lodash@4.17.21);
 * - a registry-shaped URL on another host: `lockfile-foreign-host`;
 * - any other URL, git repository or local tarball that the project did not ask for:
 *   `lockfile-undeclared-url`;
 * - another package in place of a direct dependency: `lockfile-name-mismatch`;
 * - plain http: `lockfile-http`;
 * - a registry package without an integrity hash, in a lockfile that records them:
 *   `lockfile-no-integrity` (npm would install it unverified).
 *
 * Local folders are not checked.
 */
export function lockfileSignals(
  entries: readonly Entry[],
  specs: ReadonlySet<string>,
  registries: readonly string[],
  direct: readonly DirectEntry[] = [],
): Map<string, Signal[]> {
  const bases = registries.flatMap((url): Registry[] => {
    const base = normalizeBase(url);
    if (base === undefined) return [];
    const parsed = new URL(base);
    return [
      {
        key: `${parsed.host}${parsed.pathname}`,
        http: parsed.protocol === 'http:',
        strict: DEFAULT_REGISTRIES.includes(base),
      },
    ];
  });
  // Longest first, so a registry under a path wins over one at the host's root.
  bases.sort((a, b) => b.key.length - a.key.length);
  const declared: Declared = {
    urls: new Set([...specs].flatMap((spec) => urlKey(spec) ?? [])),
    repos: new Set([...specs].flatMap((spec) => repoKey(spec) ?? [])),
    tarballs: [...specs].flatMap((spec) => tarballPath(spec) ?? []),
  };
  const recordsIntegrity = entries.some((e) => e.source === 'registry' && e.integrity !== undefined);

  const out = new Map<string, Signal[]>();
  const add = (e: Entry, signal: Signal) => {
    const id = `${e.name}@${e.version}`;
    const list = out.get(id) ?? [];
    if (!list.some((s) => s.code === signal.code && s.text === signal.text)) list.push(signal);
    out.set(id, list);
  };
  for (const { entry, signal } of replaced(entries, specs, direct)) add(entry, signal);
  for (const e of entries) for (const signal of entrySignals(e, bases, declared, recordsIntegrity)) add(e, signal);
  return out;
}

/** Whether a signal says the lockfile URL itself cannot be trusted (do not fetch it). */
export function isUrlSignal(signal: Pick<Signal, 'code'>): boolean {
  return URL_CODES.has(signal.code);
}

/** What the project's own specs point to besides the registry. */
interface Declared {
  /** `host/path`. */
  urls: ReadonlySet<string>;
  /** repoKey of git specs. */
  repos: ReadonlySet<string>;
  tarballs: readonly string[];
}

/**
 * Direct dependencies whose entry is another package: the project asks for `lodash@^4`,
 * the lockfile installs `evil-pkg` under that name, and frozen installs do not compare the
 * two. Only direct ones: the specs of dependencies are written nowhere but in the lockfile,
 * and their aliases are common (`string-width-cjs`).
 */
function replaced(
  entries: readonly Entry[],
  specs: ReadonlySet<string>,
  direct: readonly DirectEntry[],
): Array<{ entry: Entry; signal: Signal }> {
  const byPath = new Map(entries.map((e) => [e.path, e]));
  // An override may put another package there on purpose: `"lodash": "npm:lodash-es@4"`.
  const aliases = new Set([...specs].filter((s) => s.startsWith('npm:')).map((s) => realName('', s)));
  return direct.flatMap(({ name, spec, to }) => {
    const entry = byPath.get(to);
    const wanted = realName(name, spec);
    if (!entry || !isRegistrySpec(spec) || entry.name === wanted || aliases.has(entry.name)) return [];
    const text = `lockfile installs ${clean(entry.name, 60)} for ${clean(wanted, 60)}, which the project asks for`;
    return [{ entry, signal: signal('lockfile-name-mismatch', text, LOCKFILE_POINTS.nameMismatch) }];
  });
}

/** A git repository or a file that no spec of the project names, or undefined. */
function undeclaredSource(e: Entry, declared: Declared): Signal | undefined {
  const resolved = e.resolved as string;
  const tarball = tarballPath(resolved);
  let what: string;
  if (tarball !== undefined) {
    if (declared.tarballs.some((d) => d === tarball || tarball.endsWith(`/${d}`) || d.endsWith(`/${tarball}`))) return undefined;
    what = 'local tarball';
  } else {
    // A folder: its files are in the repository, where a reviewer sees them.
    if (e.source === 'file') return undefined;
    const repo = repoKey(resolved);
    if (repo !== undefined && declared.repos.has(repo)) return undefined;
    what = 'git source';
  }
  // As the lockfile writes it, without scheme and commit, to find the line and its history.
  const written = resolved.replace(/^[a-z][a-z0-9+.-]*:(?:\/\/)?/i, '').replace(/#.*$/, '');
  const text = `${what} no project package.json asks for: ${clean(written, 90)}`;
  return signal('lockfile-undeclared-url', text, LOCKFILE_POINTS.undeclaredUrl, written);
}

function entrySignals(
  e: Entry,
  bases: readonly Registry[],
  declared: Declared,
  recordsIntegrity: boolean,
): Signal[] {
  const found: Signal[] = [];
  const later: Signal[] = [];
  if (e.source === 'registry' && recordsIntegrity && e.integrity === undefined && !e.bundled) {
    later.push(signal('lockfile-no-integrity', 'no integrity hash in the lockfile', LOCKFILE_POINTS.noIntegrity));
  }
  if (e.resolved === undefined) return later;
  const url = e.source === 'git' || e.source === 'file' ? undefined : parseUrl(e.resolved);
  if (url === undefined) {
    const undeclared = undeclaredSource(e, declared);
    return undeclared ? [undeclared, ...later] : later;
  }

  const key = `${url.host}${url.pathname}`;
  const base = bases.find((b) => key.startsWith(b.key));
  if (url.protocol === 'http:' && !base?.http) {
    found.push(signal('lockfile-http', 'lockfile URL uses plain http', LOCKFILE_POINTS.http, key));
  }
  const shown = clean(`${url.host}${url.pathname}`, 90);
  if (declared.urls.has(key)) {
    // The project asked for this URL itself.
  } else if (base === undefined && e.source === 'registry') {
    const text = `lockfile URL on ${url.host}, not a configured registry`;
    found.unshift(signal('lockfile-foreign-host', text, LOCKFILE_POINTS.foreignHost, key));
  } else if (base === undefined) {
    const text = `URL tarball no project package.json asks for: ${shown}`;
    found.unshift(signal('lockfile-undeclared-url', text, LOCKFILE_POINTS.undeclaredUrl, key));
  } else if (!namesPackage(key.slice(base.key.length), e.name, e.version, base.strict)) {
    const text = `lockfile URL is for another package or version: ${shown}`;
    found.unshift(signal('lockfile-url-mismatch', text, LOCKFILE_POINTS.urlMismatch, key));
  }
  return [...found, ...later];
}

/**
 * Whether a tarball path under a registry names this package and version. npmjs and
 * yarnpkg: exactly `<name>/-/<base>-<version>.tgz`. Other registries shape it their own
 * way (Artifactory `@s/n/-/@s/n-1.0.0.tgz`, GitHub Packages `download/@s/n/1.0.0/<sha>`):
 * the name must be there as whole path segments, not inside another scope, followed by
 * the version.
 */
export function namesPackage(path: string, name: string, version: string, strict: boolean): boolean {
  const rel = safeDecode(path);
  const base = name.slice(name.lastIndexOf('/') + 1);
  if (rel === `${name}/-/${base}-${version}.tgz` || rel === `${name}/-/${name}-${version}.tgz`) return true;
  if (strict) return false;
  const segs = rel.split('/');
  const want = name.split('/');
  for (let i = 0; i + want.length <= segs.length; i++) {
    const here = want.every((w, j) => segs[i + j] === w);
    const inOtherScope = want.length === 1 && i > 0 && (segs[i - 1] as string).startsWith('@');
    if (here && !inOtherScope) return segs.slice(i + want.length).some((s) => s.includes(version));
  }
  return false;
}

/** `https://Host/a/b` -> `https://host/a/b/`; undefined unless it is an http(s) URL. */
export function normalizeBase(url: string): string | undefined {
  const parsed = parseUrl(url.trim());
  if (parsed === undefined) return undefined;
  return `${parsed.protocol}//${parsed.host}${parsed.pathname.replace(/\/*$/, '/')}`;
}

export interface RegistryConfig {
  /** Base URLs, DEFAULT_REGISTRIES first. */
  registries: string[];
  /** Scopes an .npmrc sends to a registry other than npmjs or yarnpkg, e.g. `@corp`. */
  privateScopes: string[];
  warnings: string[];
}

/**
 * The registries a lockfile may fetch tarballs from: npmjs and yarnpkg, `--registry`,
 * `$npm_config_registry`, and the `registry` / `@scope:registry` settings of the .npmrc
 * next to the lockfile and of the user config npm reads (`$npm_config_userconfig`, which
 * npm and npx set). A setting that cannot be read is a warning and is left out, which only
 * makes the check stricter; a bad `--registry` is an InputError.
 */
export async function allowedRegistries(
  lockfile: string,
  extra: readonly string[],
  env: Env,
): Promise<RegistryConfig> {
  const warnings: string[] = [];
  const found = [...DEFAULT_REGISTRIES];
  const privateScopes = new Set<string>();
  for (const url of extra) {
    const base = normalizeBase(url);
    if (base === undefined) throw new InputError(`--registry must be an http(s) URL, got "${url}"`);
    found.push(base);
  }
  const fromEnv = env['npm_config_registry'] ?? env['NPM_CONFIG_REGISTRY'];
  if (fromEnv) {
    const base = normalizeBase(fromEnv);
    if (base === undefined) warnings.push(`npm_config_registry is not an http(s) URL; ignored`);
    else found.push(base);
  }
  const userconfig = env['npm_config_userconfig'] ?? env['NPM_CONFIG_USERCONFIG'];
  const files = [join(dirname(lockfile), '.npmrc'), ...(userconfig ? [userconfig] : [])];
  for (const file of new Set(files)) {
    let text: string;
    try {
      text = await readFile(file, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        warnings.push(`cannot read ${file}: ${(err as Error).message}; its registries are not trusted`);
      }
      continue;
    }
    const { urls, problems, scopes } = npmrcRegistries(text, env);
    for (const p of problems) warnings.push(`${file}: ${p}`);
    for (const { scope, url } of scopes) {
      const base = normalizeBase(url);
      if (base !== undefined && !DEFAULT_REGISTRIES.includes(base.replace(/^http:/, 'https:'))) privateScopes.add(scope);
    }
    for (const url of urls) {
      const base = normalizeBase(url);
      if (base === undefined) warnings.push(`${file}: registry "${clean(url, 80)}" is not an http(s) URL; ignored`);
      else found.push(base);
    }
  }
  return { registries: [...new Set(found)], privateScopes: [...privateScopes].sort(), warnings };
}

/**
 * The `registry` and `@scope:registry` values of an .npmrc, with `${VAR}` expanded the
 * way npm does (`${VAR?}` may be unset). Lines it cannot expand are reported, not guessed.
 */
export function npmrcRegistries(
  text: string,
  env: Env,
): { urls: string[]; problems: string[]; scopes: Array<{ scope: string; url: string }> } {
  const urls: string[] = [];
  const problems: string[] = [];
  const scopes: Array<{ scope: string; url: string }> = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#') || line.startsWith(';')) return;
    const m = /^(?:(@[^:=\s]+):)?registry\s*=\s*(.*)$/i.exec(line);
    if (!m) return;
    let value = (m[2] as string).trim().replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
    let missing: string | undefined;
    value = value.replace(/\$\{([^${}?]+)(\?)?\}/g, (_, name: string, optional: string | undefined) => {
      const v = env[name];
      if (v === undefined && optional === undefined) missing ??= name;
      return v ?? '';
    });
    if (missing !== undefined) problems.push(`line ${i + 1}: registry uses \${${missing}}, which is not set; ignored`);
    else if (value !== '') {
      urls.push(value);
      if (m[1] !== undefined) scopes.push({ scope: (m[1] as string).toLowerCase(), url: value });
    }
  });
  return { urls, problems, scopes };
}

/**
 * Dependency specs from the package.json next to the lockfile. Yarn 1 records no specs of
 * the project itself, and for the other formats it changes nothing. No package.json, or one
 * that cannot be read, gives none (with a warning for the latter).
 */
export async function manifestSpecs(lockfile: string, warnings: string[]): Promise<string[]> {
  return (await manifestDeps(lockfile, warnings)).specs;
}

/** Workspace folders read at most: the patterns come from the repository being checked. */
const MAX_WORKSPACES = 1000;

/**
 * Dependency specs and names (real names behind npm aliases) of the package.json next to
 * the lockfile and of its `workspaces`, plus the specs of its overrides and resolutions.
 */
export async function manifestDeps(
  lockfile: string,
  warnings: string[],
): Promise<{ specs: string[]; names: string[]; pairs: Array<{ name: string; spec: string }> }> {
  const root = dirname(lockfile);
  const out = { specs: [] as string[], names: [] as string[], pairs: [] as Array<{ name: string; spec: string }> };
  const manifest = await readManifest(join(root, 'package.json'), warnings);
  if (!manifest) return out;
  const manifests = [manifest];
  for (const file of await workspaceManifests(root, manifest['workspaces'], warnings)) {
    const workspace = await readManifest(file, warnings);
    if (workspace) manifests.push(workspace);
  }
  for (const m of manifests) {
    for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      const deps = m[field];
      if (!isObject(deps)) continue;
      for (const [name, spec] of Object.entries(deps)) {
        if (typeof spec !== 'string') continue;
        out.specs.push(spec);
        out.names.push(realName(name, spec));
        out.pairs.push({ name, spec });
      }
    }
  }
  const pnpm = manifest['pnpm'];
  for (const forced of [manifest['overrides'], manifest['resolutions'], isObject(pnpm) ? pnpm['overrides'] : undefined]) {
    out.specs.push(...nestedStrings(forced));
  }
  return out;
}

async function readManifest(file: string, warnings: string[]): Promise<Record<string, unknown> | undefined> {
  try {
    const doc: unknown = JSON.parse(await readFile(file, 'utf8'));
    return isObject(doc) ? doc : undefined;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      warnings.push(`cannot read ${file}: ${(err as Error).message}`);
    }
    return undefined;
  }
}

/** The package.json files of `workspaces` (a list, or `{ packages: [...] }` in Yarn 1), below `root` only. */
async function workspaceManifests(root: string, workspaces: unknown, warnings: string[]): Promise<string[]> {
  const list = isObject(workspaces) ? workspaces['packages'] : workspaces;
  const patterns = (Array.isArray(list) ? list : []).filter(
    (p): p is string => typeof p === 'string' && !p.startsWith('!') && !isAbsolute(p) && !p.split(/[\\/]/).includes('..'),
  );
  const found = new Set<string>();
  const skip = (name: string) => /(?:^|[\\/])(?:node_modules|\.git)$/.test(name);
  for (const pattern of patterns) {
    for await (const file of glob(`${pattern.replace(/\/+$/, '')}/package.json`, { cwd: root, exclude: skip })) {
      if (found.size >= MAX_WORKSPACES) {
        warnings.push(`more than ${MAX_WORKSPACES} workspace folders: the rest were not read`);
        return [...found];
      }
      found.add(join(root, file));
    }
  }
  return [...found].sort();
}

/** Every string in nested objects: npm overrides nest by dependent. */
function nestedStrings(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  return isObject(value) ? Object.values(value).flatMap(nestedStrings) : [];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function signal(code: SignalCode, text: string, points: number, url?: string): Signal {
  return url === undefined ? { code, text, points } : { code, text, points, url };
}

/** An http(s) URL, or undefined. */
function parseUrl(text: string): URL | undefined {
  if (!/^https?:\/\//i.test(text)) return undefined;
  try {
    return new URL(text);
  } catch {
    return undefined;
  }
}

/** `host/path` of an http(s) URL, for comparing URLs whatever their scheme, query or fragment. */
function urlKey(text: string): string | undefined {
  const url = parseUrl(text);
  return url === undefined ? undefined : `${url.host}${url.pathname}`;
}

function safeDecode(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}
