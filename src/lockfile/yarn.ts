import { InputError } from '../errors.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { binCommands } from './bin.ts';
import { PackageCollector, type DepGraphData, type LockfileData } from './collect.ts';
import { isGitSpec, realName, splitNameSpec } from './spec.ts';
import { parseYaml, type YamlValue } from './yaml.ts';

/**
 * Parse `yarn.lock`: Yarn 1 (its own format) and Yarn 2+ "Berry" (YAML with __metadata).
 *
 * Neither format records which packages are dev dependencies, so every package is
 * reported as prod: the conservative answer, since dev-only packages only ever get a
 * discount. The caller warns about it.
 */
export function parseYarnLockfile(text: string): LockedPackage[] {
  return readYarnLockfile(text).packages;
}

/**
 * The packages, every copy of each, and the project's dependency specs, from a yarn.lock.
 * Yarn 1 records no project specs: those come from package.json.
 */
export function readYarnLockfile(text: string): LockfileData {
  return /^__metadata:/m.test(text) ? parseBerry(text) : parseClassic(text);
}

// ---------------------------------------------------------------- Yarn 1

interface ClassicEntry {
  line: number;
  specs: string[];
  fields: Map<string, string>;
  /** `dependencies` and `optionalDependencies`: name -> range. */
  deps: Map<string, string>;
}

function parseClassic(text: string): LockfileData {
  if (!/^# yarn lockfile v1\s*$/m.test(text)) {
    throw new InputError('yarn.lock: neither a Yarn 1 lockfile ("# yarn lockfile v1") nor a Yarn 2+ one');
  }
  const out = new PackageCollector();
  const entries = [...classicEntries(text)];
  out.graph(specGraph(entries.map((e) => ({ path: e.specs.join(', '), specs: e.specs, deps: e.deps }))));
  for (const entry of entries) {
    const first = entry.specs[0] as string;
    const parsed = splitNameSpec(first);
    const version = entry.fields.get('version');
    if (!parsed || !version) throw new InputError(`yarn.lock: line ${entry.line}: entry without name or version`);
    const name = realName(parsed.name, parsed.spec);
    const resolved = entry.fields.get('resolved');
    const integrity = entry.fields.get('integrity');
    out.add({
      name,
      version,
      source: classicSource(parsed.spec, resolved, name, version),
      path: entry.specs.join(', '),
      dev: false,
      optional: false,
      // With an offline mirror, Yarn 1 records a bare file name: the mirror is its own config.
      ...(resolved && !/^[^/:]+$/.test(resolved) && { resolved }),
      ...(integrity && { integrity }),
    });
  }
  return out.data();
}

/** Entries are a header line of specs at column 0, then `  field value` lines. */
function* classicEntries(text: string): Generator<ClassicEntry> {
  let current: ClassicEntry | undefined;
  let section: string | undefined;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] as string;
    if (raw.trim() === '' || raw.trimStart().startsWith('#')) continue;
    if (!raw.startsWith(' ')) {
      if (current) yield current;
      if (!raw.endsWith(':')) throw new InputError(`yarn.lock: line ${i + 1}: expected an entry header`);
      current = { line: i + 1, specs: splitSpecs(raw.slice(0, -1), i + 1), fields: new Map(), deps: new Map() };
      section = undefined;
      continue;
    }
    if (!current) throw new InputError(`yarn.lock: line ${i + 1}: field outside an entry`);
    // The entry's own two-space fields; four-space lines list a dependency section.
    if (raw.startsWith('  ') && !raw.startsWith('   ')) {
      section = /^ {2}(\S+):$/.exec(raw)?.[1];
      const m = /^ {2}(\S+)\s+(.+)$/.exec(raw);
      if (m) current.fields.set(m[1] as string, unquote(m[2] as string, i + 1));
    } else if (section === 'dependencies' || section === 'optionalDependencies') {
      const m = /^ {4}(\S+)\s+(.+)$/.exec(raw);
      if (m) current.deps.set(unquote(m[1] as string, i + 1), unquote(m[2] as string, i + 1));
    }
  }
  if (current) yield current;
}

/**
 * The graph of a yarn.lock: an entry's dependency `name` + `range` is the entry whose
 * header lists `name@range`. `roots` are the workspace entries' dependencies (Yarn 2+);
 * Yarn 1 has none, and the caller looks package.json's up in `bySpec`.
 */
function specGraph(
  entries: ReadonlyArray<{ path: string; specs: readonly string[]; deps: ReadonlyMap<string, string>; workspace?: boolean }>,
): DepGraphData {
  const bySpec = new Map<string, string>();
  for (const e of entries) for (const spec of e.specs) bySpec.set(spec, e.path);
  const find = (name: string, range: string) => bySpec.get(`${name}@${range}`) ?? bySpec.get(`${name}@npm:${range}`);
  const edges = new Map<string, string[]>();
  const roots: string[] = [];
  for (const e of entries) {
    const found = [...e.deps].flatMap(([name, range]) => find(name, range) ?? []);
    edges.set(e.path, found);
    if (e.workspace) roots.push(...found);
  }
  return { roots: [...new Set(roots)], edges, bySpec };
}

function splitSpecs(header: string, line: number): string[] {
  return header.split(/,\s*/).map((s) => unquote(s.trim(), line));
}

function unquote(value: string, line: number): string {
  if (!value.startsWith('"')) return value;
  try {
    return JSON.parse(value) as string;
  } catch {
    throw new InputError(`yarn.lock: line ${line}: bad quoted string`);
  }
}

function classicSource(spec: string, resolved: string | undefined, name: string, version: string): PackageSource {
  if (isGitSpec(spec) || (resolved && /^https:\/\/codeload\.github\.com\//.test(resolved))) return 'git';
  if (spec.startsWith('file:') || spec.startsWith('link:') || resolved?.startsWith('file:')) return 'file';
  if (resolved === undefined) return 'registry';
  if (isGitSpec(resolved)) return 'git';
  const base = name.slice(name.lastIndexOf('/') + 1);
  const path = resolved.replace(/#.*$/, '');
  return path.endsWith(`/-/${base}-${version}.tgz`) ? 'registry' : 'remote';
}

// ---------------------------------------------------------------- Yarn 2+

type Obj = { [key: string]: YamlValue };

function parseBerry(text: string): LockfileData {
  const doc = parseYaml(text, 'yarn.lock');
  if (!isObj(doc)) throw new InputError('yarn.lock: top level is not a mapping');
  const out = new PackageCollector();
  const graphEntries: Array<{ path: string; specs: string[]; deps: Map<string, string>; workspace: boolean }> = [];
  for (const [key, info] of Object.entries(doc)) {
    if (key === '__metadata' || !isObj(info)) continue;
    const deps = new Map<string, string>();
    for (const field of ['dependencies', 'optionalDependencies']) {
      const d = info[field];
      if (isObj(d)) for (const [n, v] of Object.entries(d)) if (typeof v === 'string') deps.set(n, v);
    }
    const resolution = typeof info['resolution'] === 'string' ? info['resolution'] : '';
    const workspace = splitNameSpec(resolution)?.spec.startsWith('workspace:') === true;
    graphEntries.push({ path: key, specs: key.split(/,\s*/), deps, workspace });
  }
  const graph = specGraph(graphEntries);
  out.graph(graph);
  for (const e of graphEntries) {
    if (!e.workspace) continue;
    for (const [name, spec] of e.deps) {
      out.directEntry(name, plainTag(spec), graph.bySpec?.get(`${name}@${spec}`) ?? graph.bySpec?.get(`${name}@npm:${spec}`));
    }
  }
  for (const [key, info] of Object.entries(doc)) {
    if (key === '__metadata') continue;
    if (!isObj(info)) throw new InputError(`yarn.lock: entry "${key}" is not a mapping`);
    const resolution = info['resolution'];
    const version = info['version'];
    if (typeof resolution !== 'string' || typeof version !== 'string') {
      throw new InputError(`yarn.lock: entry "${key}" has no resolution or version`);
    }
    const parsed = splitNameSpec(resolution);
    if (!parsed) throw new InputError(`yarn.lock: cannot read resolution "${resolution}"`);
    const source = berrySource(parsed.spec, resolution);
    if (source === undefined) {
      // A workspace: its dependencies are the project's own specs.
      const own = isObj(info['dependencies']) ? Object.entries(info['dependencies']) : [];
      out.specsOf(Object.fromEntries(own.map(([n, spec]) => [n, typeof spec === 'string' ? plainTag(spec) : spec])));
      continue;
    }
    const bin = binCommands(parsed.name, info['bin']);
    out.add({
      name: parsed.name,
      version,
      source,
      path: key,
      dev: false,
      optional: false,
      ...((source === 'remote' || source === 'git') && { resolved: parsed.spec }),
      ...(bin.length > 0 && { bin }),
    });
  }
  return out.data();
}

/** Yarn 2+ writes the tag `latest` as `npm:latest`, which npm would read as an alias. */
function plainTag(spec: string): string {
  return /^npm:[^@]+$/.test(spec) ? spec.slice('npm:'.length) : spec;
}

/**
 * The source of a Berry resolution by its protocol; undefined for workspaces (local
 * code). An unknown protocol is an error rather than a guess.
 */
function berrySource(spec: string, resolution: string): PackageSource | undefined {
  if (spec.startsWith('workspace:')) return undefined;
  if (spec.startsWith('npm:')) return 'registry';
  // patch:<inner resolution>#<patch file>: the patched base comes from the registry.
  if (spec.startsWith('patch:')) return /^patch:[^#]*@npm%3A/.test(spec) ? 'registry' : 'file';
  if (isGitSpec(spec) || /#commit=/.test(spec)) return 'git';
  if (/^(file|link|portal|exec):/.test(spec)) return 'file';
  if (/^https?:/.test(spec)) return 'remote';
  throw new InputError(`yarn.lock: unknown resolution protocol in "${resolution}"`);
}

function isObj(value: YamlValue | undefined): value is Obj {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
