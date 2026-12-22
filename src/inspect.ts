import { readFile } from 'node:fs/promises';

import { ACTION_LABELS, ACTION_MEANING, actionFor } from './actions.ts';
import { applyAllowlist, type AllowEntry } from './allowlist.ts';
import { queryOsv } from './advisories/osv.ts';
import { checkContents, wantsContentCheck } from './content/check.ts';
import { paint } from './color.ts';
import { InputError, ServiceError } from './errors.ts';
import type { HttpOptions } from './http.ts';
import { loadIntel, type Intel } from './intel/cache.ts';
import { parseLockfile, rejectUnreadable } from './lockfile/index.ts';
import { splitNameSpec } from './lockfile/spec.ts';
import { binSignal } from './lockfile/bin.ts';
import { allowedRegistries, isUrlSignal, lockfileSignals, manifestDeps, normalizeBase } from './lockfile/tamper.ts';
import { checkConfusion } from './registry/confusion.ts';
import {
  asScanned,
  lookup,
  nearbyVersions,
  packageExists,
  shadowsOf,
  type PackageDocs,
  type ProvenanceSource,
  type RegistryFacts,
} from './registry/registry.ts';
import { hijackSignals } from './registry/signals.ts';
import { typosquatSignal } from './registry/typosquat.ts';
import { allowedText } from './report.ts';
import { renderAction, verdictLines, widthOf, type Style } from './terminal.ts';
import { buildFindings, type FailOn, type Finding, type Reason } from './score.ts';
import { clean } from './text.ts';
import type { Env, LockedPackage, Signal } from './types.ts';
import { VERSION } from './version.ts';

/**
 * `deepwatch inspect <name@version>`: everything deepwatch can tell about one package
 * version, for deciding whether it was hijacked. The registry part has no age limits
 * (unlike a scan), but the score and the verdict are the ones a scan would give.
 */

export interface InspectOptions {
  /** `name@version`, e.g. `lodash@4.17.21` or `@scope/name@1.0.0`. */
  spec: string;
  failOn: FailOn;
  cacheDir: string;
  cooldownHours?: number;
  /** The registry to ask. Default: npmjs. */
  registry?: string;
  /** Show this package's entries in a lockfile, and check them for tampering. */
  lockfile?: string;
  /** Accepted risk (`--allowlist`), as in a scan: only the entries for this version matter. */
  allowlist?: readonly AllowEntry[];
  /** Read the tarball when a scan would (`--no-content` turns it off). Default true. */
  content?: boolean;
  offline?: boolean;
  osvUrl?: string;
  kevUrls?: string[];
  epssBaseUrl?: string;
  http?: HttpOptions;
  now?: () => Date;
  env?: Env;
}

export interface Dependency {
  name: string;
  range: string;
}

export interface DependencyChanges {
  added: Dependency[];
  removed: Dependency[];
  changed: Array<{ name: string; from: string; to: string }>;
}

export interface Inspection {
  tool: 'deepwatch';
  version: string;
  generatedAt: string;
  package: { name: string; version: string; registry: string; tarball: string; page?: string };
  registry: {
    /** What the registry says about this version. */
    status: 'published' | 'removed' | 'unknown-package' | 'no-access' | 'not-found';
    uploadedAt?: string;
    publishedAt?: string;
    previous?: { version: string; publishedAt?: string };
    /** Other versions published within 24 hours of this one: a takeover often publishes several. */
    nearby: Array<{ version: string; publishedAt: string }>;
    deprecated?: string;
    files?: { count?: number; bytes?: number; previousCount?: number; previousBytes?: number };
    installScripts: Record<string, string>;
    previousInstallScripts?: Record<string, string>;
    dependencies: DependencyChanges;
    provenance: {
      current: boolean;
      previous?: boolean;
      currentSource?: ProvenanceSource;
      previousSource?: ProvenanceSource;
    };
    /** No earlier version was published by this npm account (the account's name is not kept). */
    firstByPublisher?: boolean;
    /** The previous version was published by CI (trusted publishing), this one was not. */
    leftTrustedPublisher?: boolean;
    /** Days from the package's first version to this one. */
    packageDays?: number;
  };
  lockfile?: {
    path: string;
    copies: Array<{ path: string; resolved?: string; integrity?: string; dev: boolean; optional: boolean }>;
    signals: Signal[];
  };
  /** Whether the tarball was read; its signals are in `finding`. */
  contents: { checked: boolean; note?: string };
  /** Score, signals and advisories as a scan would report them; absent when nothing was found. */
  finding?: Finding;
  failOn: FailOn;
  failed: boolean;
  warnings: string[];
}

const NPMJS = 'https://registry.npmjs.org';
const CONTENT_CODES: ReadonlySet<string> = new Set([
  'manifest-mismatch',
  'install-capability-added',
  'obfuscated-code',
  'risky-build-file',
  'runtime-capability-added',
  'disguised-file',
  'new-binary',
  'content-integrity-mismatch',
]);

export async function inspect(opts: InspectOptions): Promise<Inspection> {
  const now = opts.now ?? (() => new Date());
  const { name, version } = parseSpec(opts.spec);
  const registry = normalizeBase(opts.registry ?? NPMJS);
  if (registry === undefined) throw new InputError(`--registry must be an http(s) URL, got "${opts.registry}"`);
  const base = registry.replace(/\/$/, '');
  const id = `${name}@${version}`;
  const cooldownHours = opts.cooldownHours ?? 72;
  const warnings: string[] = [];
  const pkg: LockedPackage = {
    name,
    version,
    source: 'registry',
    paths: [],
    dev: false,
    optional: false,
    hasInstallScript: false,
    resolved: `${base}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`,
  };

  // The lockfile is only read, never fetched from: a tampered URL there is not requested.
  const lock = opts.lockfile ? await lockfileView(opts.lockfile, id, opts.env ?? process.env, warnings) : undefined;
  if (lock?.pkg) {
    Object.assign(pkg, { paths: lock.pkg.paths, dev: lock.pkg.dev, optional: lock.pkg.optional });
    if (lock.pkg.integrity) pkg.integrity = lock.pkg.integrity;
  }

  const http = opts.http && { http: opts.http };
  const registryOpts = { cacheDir: opts.cacheDir, now: now(), cooldownHours, ...http };
  // As the lockfile records it, unless that URL is not to be trusted. Only npmjs is asked.
  const locked = lock?.pkg?.resolved !== undefined && !lock.signals.some(isUrlSignal) ? lock.pkg : pkg;
  const [osv, found, confusion] = await Promise.all([
    queryOsv([{ name, version }], { ...(opts.osvUrl && { baseUrl: opts.osvUrl }), ...http }),
    lookupSafely(pkg, { ...registryOpts, deep: true }),
    checkConfusion([locked], { cacheDir: opts.cacheDir, privateScopes: lock?.privateScopes ?? [], ...http }),
  ]);
  warnings.push(...confusion.warnings);
  const facts = typeof found.facts === 'object' ? found.facts : undefined;
  let status: Inspection['registry']['status'] = facts?.removed ? 'removed' : facts ? 'published' : 'not-found';
  if (found.facts === 'no-access') status = 'no-access';
  if ((status === 'removed' || status === 'not-found') && !(await packageExists(name, registryOpts, base))) {
    status = 'unknown-package';
  }
  if (status === 'unknown-package') {
    if (osv.advisories.size === 0) throw new InputError(`${base} has no package named ${name}, and OSV knows none`);
    warnings.push(`${base} has no package named ${name}`);
  }
  if (status === 'no-access') warnings.push(`${base} refused access to ${name}`);
  if (status === 'not-found') warnings.push(`${base} has ${name}, but not version ${version}`);

  const cves = new Set([...osv.advisories.values()].flatMap((a) => a.cves));
  let intel: Intel | undefined;
  if (cves.size > 0) {
    intel = await loadIntel(cves, {
      cacheDir: opts.cacheDir,
      ...(opts.offline && { offline: true }),
      ...(opts.kevUrls && { kevUrls: opts.kevUrls }),
      ...(opts.epssBaseUrl && { epssBaseUrl: opts.epssBaseUrl }),
      ...(opts.http && { http: opts.http }),
      now,
    });
    warnings.push(...intel.warnings);
  }

  // A name the registry never had was not removed: no registry signal for it.
  const scanned = facts && status !== 'unknown-package' ? asScanned(facts, now(), cooldownHours) : undefined;
  const registrySignals = scanned ? hijackSignals(scanned, now(), cooldownHours) : [];
  // At any age, as a scan does from the lockfile.
  const bin = binSignal(shadowsOf(name, found.docs?.versions[version]));
  // A scan checks the names the project chose: here the one asked about, unless the
  // lockfile says it only came in through another package.
  const squat = lock?.pkg && !lock.direct.has(name) ? undefined : typosquatSignal(name);
  const signals: Signal[] = [
    ...(lock?.signals ?? []),
    ...(bin ? [bin] : []),
    ...(confusion.signals.get(id) ?? []),
    ...registrySignals.filter((s) => s.code !== 'bin-shadows-command'),
    ...(squat ? [squat] : []),
  ];
  // The same rule as a scan, so the verdict stays the same; a tampered lockfile URL is never fetched.
  let contents: Inspection['contents'] = { checked: false, note: 'turned off (--no-content)' };
  if (opts.content !== false) {
    if (scanned && wantsContentCheck(scanned, registrySignals)) {
      const found = await checkContents([{ pkg, tarball: pkg.resolved as string, facts: scanned }], {
        cacheDir: opts.cacheDir,
        ...http,
      });
      warnings.push(...found.warnings);
      signals.push(...(found.signals.get(id) ?? []));
      contents = found.checked.length > 0 ? { checked: true } : { checked: false, note: 'could not be read' };
    } else {
      contents = { checked: false, note: 'not read: no registry signal and no install script in a recent upload' };
    }
  }
  const [finding] = buildFindings([pkg], osv.byPackage, osv.advisories, intel, opts.failOn, new Map([[id, signals]]));
  if (opts.allowlist) {
    const own = opts.allowlist.filter((e) => e.package === id);
    warnings.push(...applyAllowlist(finding ? [finding] : [], own, opts.failOn, now()));
  }
  if (finding && facts?.previous) finding.previous = facts.previous.version;

  return {
    tool: 'deepwatch',
    version: VERSION,
    generatedAt: now().toISOString(),
    package: {
      name,
      version,
      registry: base,
      tarball: pkg.resolved as string,
      ...(base === NPMJS && { page: `https://www.npmjs.com/package/${name}/v/${encodeURIComponent(version)}` }),
    },
    registry: registryView(status, version, facts, found.docs),
    ...(lock && { lockfile: { path: opts.lockfile as string, copies: lock.copies, signals: lock.signals } }),
    contents,
    ...(finding && { finding }),
    failOn: opts.failOn,
    failed: finding?.failing ?? false,
    warnings,
  };
}

/** `name@version` with an exact version; anything else is an InputError. */
export function parseSpec(spec: string): { name: string; version: string } {
  const parts = splitNameSpec(spec.trim());
  const usage = `inspect takes one package as name@version, e.g. lodash@4.17.21, got "${clean(spec, 80)}"`;
  if (!parts) throw new InputError(usage);
  const { name, spec: version } = parts;
  const validName = /^(@[a-z0-9][\w.~-]*\/)?[a-z0-9_.~-][\w.~-]*$/i.test(name);
  const exactVersion = /^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$/.test(version);
  if (!validName || !exactVersion) throw new InputError(usage);
  return { name, version };
}

async function lookupSafely(pkg: LockedPackage, opts: Parameters<typeof lookup>[2]): ReturnType<typeof lookup> {
  try {
    return await lookup(pkg, pkg.resolved as string, opts);
  } catch (err) {
    // The tarball answered, but the packument did not: report it like a scan does.
    if (err instanceof ServiceError && err.status !== undefined && err.status < 500) {
      return { facts: err.status === 401 || err.status === 403 ? 'no-access' : 'not-found' };
    }
    throw err;
  }
}

async function lockfileView(path: string, id: string, env: Env, warnings: string[]) {
  rejectUnreadable(path);
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch (err) {
    throw new InputError(`cannot read ${path}: ${(err as Error).message}`);
  }
  const parsed = parseLockfile(path, text);
  warnings.push(...parsed.warnings);
  const config = await allowedRegistries(path, [], env);
  warnings.push(...config.warnings);
  const manifest = await manifestDeps(path, warnings);
  const specs = new Set([...parsed.specs, ...manifest.specs]);
  const entries = parsed.entries.filter((e) => `${e.name}@${e.version}` === id);
  if (entries.length === 0) warnings.push(`${id} is not in ${path}`);
  return {
    pkg: parsed.packages.find((p) => `${p.name}@${p.version}` === id),
    copies: entries.map((e) => ({
      path: e.path,
      ...(e.resolved !== undefined && { resolved: e.resolved }),
      ...(e.integrity !== undefined && { integrity: e.integrity }),
      dev: e.dev,
      optional: e.optional,
    })),
    direct: new Set([...parsed.directNames, ...manifest.names]),
    privateScopes: config.privateScopes,
    // Signals need the whole lockfile: whether integrity is recorded is judged across it.
    signals: lockfileSignals(parsed.entries, specs, config.registries, parsed.direct).get(id) ?? [],
  };
}

function registryView(
  status: Inspection['registry']['status'],
  version: string,
  facts: RegistryFacts | undefined,
  docs: PackageDocs | undefined,
): Inspection['registry'] {
  const view: Inspection['registry'] = {
    status,
    nearby: [],
    installScripts: docs?.scripts.current ?? {},
    dependencies: { added: [], removed: [], changed: [] },
    provenance: { current: facts?.current?.provenance ?? false },
  };
  if (!facts || !docs) return facts?.uploadedAt ? { ...view, uploadedAt: facts.uploadedAt } : view;
  const prev = facts.previous?.version;
  const time = isObject(docs.full) && isObject(docs.full['time']) ? docs.full['time'] : {};
  if (facts.uploadedAt) view.uploadedAt = facts.uploadedAt;
  if (facts.publishedAt) view.publishedAt = facts.publishedAt;
  if (prev) {
    const at = time[prev];
    view.previous = { version: prev, ...(typeof at === 'string' && { publishedAt: at }) };
  }
  if (facts.publishedAt) view.nearby = nearbyVersions(time, version);
  const raw = (v: string | undefined) => (v !== undefined && isObject(docs.versions[v]) ? docs.versions[v] : {});
  const current = raw(version);
  if (typeof current['deprecated'] === 'string') view.deprecated = current['deprecated'];
  const dist = (r: Record<string, unknown>) => (isObject(r['dist']) ? r['dist'] : {});
  const num = (value: unknown) => (typeof value === 'number' ? value : undefined);
  const files = {
    count: num(dist(current)['fileCount']),
    bytes: num(dist(current)['unpackedSize']),
    previousCount: num(dist(raw(prev))['fileCount']),
    previousBytes: num(dist(raw(prev))['unpackedSize']),
  };
  view.files = Object.fromEntries(Object.entries(files).filter(([, v]) => v !== undefined));
  if (docs.scripts.previous) view.previousInstallScripts = docs.scripts.previous;
  if (prev) view.dependencies = diffDependencies(dependencies(raw(prev)), dependencies(current));
  view.provenance = {
    current: facts.current?.provenance ?? false,
    ...(facts.previous && { previous: facts.previous.provenance }),
    ...(facts.current?.provenanceSource && { currentSource: facts.current.provenanceSource }),
    ...(facts.previous?.provenanceSource && { previousSource: facts.previous.provenanceSource }),
  };
  if (facts.newPublisher) view.firstByPublisher = true;
  if (facts.leftTrustedPublisher) view.leftTrustedPublisher = true;
  if (facts.packageDays !== undefined) view.packageDays = facts.packageDays;
  return view;
}

function dependencies(raw: Record<string, unknown>): Map<string, string> {
  const out = new Map<string, string>();
  for (const field of ['dependencies', 'optionalDependencies']) {
    const deps = raw[field];
    if (!isObject(deps)) continue;
    for (const [name, range] of Object.entries(deps)) out.set(name, String(range));
  }
  return out;
}

function diffDependencies(before: Map<string, string>, after: Map<string, string>): DependencyChanges {
  const added = [...after].filter(([n]) => !before.has(n)).map(([name, range]) => ({ name, range }));
  const removed = [...before].filter(([n]) => !after.has(n)).map(([name, range]) => ({ name, range }));
  const changed = [...after]
    .filter(([n, r]) => before.has(n) && before.get(n) !== r)
    .map(([name, to]) => ({ name, from: before.get(name) as string, to }));
  return { added, removed, changed };
}

/** The inspection as text, in sections; every string from outside is made safe to print. */
export function renderInspection(i: Inspection, style: Style = {}): string {
  const c = paint(style.color ?? false);
  const r = i.registry;
  const out: string[] = [
    c.bold(clean(`${i.package.name}@${i.package.version}`)),
    ...row('page', i.package.page ?? i.package.tarball),
  ];

  out.push('', c.bold('Registry'));
  const status: Record<Inspection['registry']['status'], string> = {
    published: 'published',
    removed: 'removed from the registry (npm removes malware this way)',
    'unknown-package': 'no package of this name on the registry',
    'no-access': 'the registry refused access',
    'not-found': 'the registry has the package, but not this version',
  };
  if (r.status !== 'published') out.push(...row('status', status[r.status]));
  if (r.publishedAt ?? r.uploadedAt) {
    const at = (r.publishedAt ?? r.uploadedAt) as string;
    out.push(...row(r.publishedAt ? 'published' : 'uploaded', `${when(at)}, ${age(at, i.generatedAt)} ago`));
  }
  if (r.previous) {
    const at = r.previous.publishedAt ? `, ${when(r.previous.publishedAt)}` : '';
    out.push(...row('previous', `${r.previous.version}${at}`));
  }
  if (r.publishedAt) {
    const nearby = r.nearby.map((n) => `${n.version} (${when(n.publishedAt)})`).join(', ');
    const text = r.nearby.length === 0
      ? 'no other version within 24 h'
      : `${r.nearby.length} other version(s) within 24 h: ${nearby}`;
    out.push(...row('nearby', text));
  }
  if (r.deprecated) out.push(...row('deprecated', r.deprecated));
  if (r.files && (r.files.bytes !== undefined || r.files.count !== undefined)) {
    const size = (bytes?: number, count?: number) =>
      [bytes !== undefined ? bytesText(bytes) : undefined, count !== undefined ? `${count} files` : undefined]
        .filter(Boolean)
        .join(' in ');
    const before = r.previous && (r.files.previousBytes !== undefined || r.files.previousCount !== undefined)
      ? ` (${r.previous.version}: ${size(r.files.previousBytes, r.files.previousCount)})`
      : '';
    out.push(...row('size', `${size(r.files.bytes, r.files.count)}${before}`));
  }
  if (r.status === 'published') {
    const scripts = Object.entries(r.installScripts).map(([hook, cmd]) => `${hook}: ${cmd}`);
    out.push(...row('scripts', scripts.length > 0 ? scripts : ['no install script']));
    if (r.previous && r.previousInstallScripts) {
      const before = Object.entries(r.previousInstallScripts).map(([hook, cmd]) => `${hook}: ${cmd}`);
      out.push(...row(`(${r.previous.version})`, before));
    }
    if (r.previous) {
      const d = r.dependencies;
      const changes = [
        ...d.added.map((x) => `+ ${x.name} ${x.range}`),
        ...d.removed.map((x) => `- ${x.name} ${x.range}`),
        ...d.changed.map((x) => `~ ${x.name} ${x.from} -> ${x.to}`),
      ];
      out.push(...row('dependencies', changes.length > 0 ? changes : [`no change since ${r.previous.version}`]));
    }
    const source = (has: boolean | undefined, s: ProvenanceSource | undefined) =>
      !has ? 'none' : s ? `${s.repository} (${s.workflow})` : 'yes (source unreadable)';
    const before = r.previous
      ? `; ${r.previous.version}: ${source(r.provenance.previous, r.provenance.previousSource)}`
      : '';
    out.push(...row('provenance', `${source(r.provenance.current, r.provenance.currentSource)}${before}`));
    out.push(
      ...row(
        'publisher',
        [
          r.firstByPublisher ? 'first release by this npm account' : 'no sign of a new npm account',
          ...(r.leftTrustedPublisher ? ['with a personal token, while CI published the previous version'] : []),
        ].join(', '),
      ),
    );
  }

  out.push('', c.bold('Advisories'));
  const advisories = i.finding?.advisories ?? [];
  if (advisories.length === 0) out.push('  none known to OSV');
  for (const a of advisories) {
    const head = `${a.id}${a.severity ? ` (${a.severity})` : ''}${a.malicious ? ' MALWARE' : ''}, score ${a.score}`;
    out.push(`  ${clean(head)}: ${clean(a.summary ?? '', 100)}`);
    out.push(`    https://osv.dev/vulnerability/${encodeURIComponent(a.id)}`);
    if (a.reasons.length > 0) out.push(`    ${clean(reasons(a.reasons))}`);
  }

  out.push('', c.bold('Contents'));
  if (!i.contents.checked) out.push(`  ${i.contents.note ?? 'not read'}`);
  else {
    const found = (i.finding?.signals ?? []).filter((s) => CONTENT_CODES.has(s.code));
    out.push(...(found.length > 0
      ? found.map((s) => `  ${clean(s.text, 200)} +${s.points}`)
      : ['  no new capability in install-time code, no new executable or obfuscated file']));
  }

  if (i.lockfile) {
    out.push('', `${c.bold('Lockfile')} ${clean(i.lockfile.path)}`);
    if (i.lockfile.copies.length === 0) out.push('  not in this lockfile');
    for (const copy of i.lockfile.copies) {
      const flags = [copy.dev ? 'dev' : '', copy.optional ? 'optional' : ''].filter(Boolean).join(', ');
      out.push(`  ${clean(copy.path, 100)}${flags ? ` (${flags})` : ''}`);
      out.push(`    ${clean(copy.resolved ?? 'no URL recorded', 140)}`);
      out.push(`    ${clean(copy.integrity ?? 'no integrity hash', 140)}`);
    }
  }

  out.push('', `${c.bold('Score')} ${i.finding?.score ?? 0}`);
  const why = [...(i.finding?.signals ?? []), ...(i.finding?.reasons ?? [])];
  out.push(...(why.length > 0 ? why.map((s) => `  ${clean(reasons([s]))}`) : ['  nothing found']));
  for (const text of i.finding ? allowedText(i.finding) : []) out.push(`  ${text}`);
  if (i.finding?.failing) {
    const action = actionFor(i.finding, i.lockfile?.path ?? 'package-lock.json');
    const color = action.kind === 'hijack' || action.kind === 'advisory' ? c.yellow : c.red;
    out.push(
      '',
      `${color(c.bold(`✖ ${ACTION_LABELS[action.kind]}`))}  ${ACTION_MEANING[action.kind]}`,
      '',
      ...renderAction(action, { c, width: widthOf(style) }),
    );
  }
  const id = clean(`${i.package.name}@${i.package.version}`);
  const verdict = `${id} ${i.failed ? 'blocks an install' : 'does not block an install'}, score ${i.finding?.score ?? 0}`;
  out.push('', ...verdictLines(i, verdict, c, widthOf(style)));
  return `${out.join('\n')}\n`;
}

/** The verdict on one line: stderr with `--json -`. */
export function inspectSummary(i: Inspection, color = false): string {
  const c = paint(color);
  const policy = typeof i.failOn === 'number' ? `score >= ${i.failOn}` : i.failOn;
  const verdict = i.failed ? c.bold(c.red('FAIL')) : c.green('PASS');
  const pkg = clean(`${i.package.name}@${i.package.version}`);
  return `${pkg}: score ${i.finding?.score ?? 0} at --fail-on ${policy}: ${verdict}`;
}

function row(label: string, value: string | readonly string[]): string[] {
  const items = typeof value === 'string' ? [value] : value;
  return items.map((item, n) => `  ${(n === 0 ? label : '').padEnd(13)} ${clean(item, 200)}`);
}

function reasons(list: readonly Reason[]): string {
  return list.map((r) => (r.points === 0 ? r.text : `${r.text} ${r.points > 0 ? '+' : ''}${r.points}`)).join('; ');
}

/** `2026-12-21 08:26 UTC`. */
function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? clean(iso, 40) : `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

function age(iso: string, nowIso: string): string {
  const ms = Date.parse(nowIso) - Date.parse(iso);
  if (Number.isNaN(ms)) return '?';
  const hours = ms / 3_600_000;
  if (hours < 1) return `${Math.max(1, Math.round(ms / 60_000))} min`;
  if (hours < 48) return `${Math.round(hours)} h`;
  return `${Math.round(hours / 24)} days`;
}

function bytesText(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
