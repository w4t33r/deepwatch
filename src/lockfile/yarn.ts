import { InputError } from '../errors.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { PackageCollector, type LockfileData } from './collect.ts';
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
}

function parseClassic(text: string): LockfileData {
  if (!/^# yarn lockfile v1\s*$/m.test(text)) {
    throw new InputError('yarn.lock: neither a Yarn 1 lockfile ("# yarn lockfile v1") nor a Yarn 2+ one');
  }
  const out = new PackageCollector();
  for (const entry of classicEntries(text)) {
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
      ...(resolved && { resolved }),
      ...(integrity && { integrity }),
    });
  }
  return out.data();
}

/** Entries are a header line of specs at column 0, then `  field value` lines. */
function* classicEntries(text: string): Generator<ClassicEntry> {
  let current: ClassicEntry | undefined;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] as string;
    if (raw.trim() === '' || raw.trimStart().startsWith('#')) continue;
    if (!raw.startsWith(' ')) {
      if (current) yield current;
      if (!raw.endsWith(':')) throw new InputError(`yarn.lock: line ${i + 1}: expected an entry header`);
      current = { line: i + 1, specs: splitSpecs(raw.slice(0, -1), i + 1), fields: new Map() };
      continue;
    }
    if (!current) throw new InputError(`yarn.lock: line ${i + 1}: field outside an entry`);
    // Only the entry's own two-space fields matter; deeper lines list its dependencies.
    if (raw.startsWith('  ') && !raw.startsWith('   ')) {
      const m = /^ {2}(\S+)\s+(.+)$/.exec(raw);
      if (m) current.fields.set(m[1] as string, unquote(m[2] as string, i + 1));
    }
  }
  if (current) yield current;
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
      out.specsOf(info['dependencies']);
      continue;
    }
    out.add({
      name: parsed.name,
      version,
      source,
      path: key,
      dev: false,
      optional: false,
      ...(source === 'remote' && { resolved: parsed.spec }),
    });
  }
  return out.data();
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
