import { clean } from '../text.ts';
import type { Signal } from '../types.ts';

/**
 * What a package's files do, read as text and never run. The checks compare a version
 * with the one before it: a package that has always downloaded its binary at install
 * time (esbuild, sharp) is not flagged, one that starts reading npm tokens is.
 */

export const CONTENT_POINTS = {
  integrityMismatch: 60,
  manifestMismatch: 50,
  capabilityAdded: 40,
  obfuscated: 25,
  newBinary: 25,
} as const;

/** One version's files, from readTgz. */
export interface Contents {
  version: string;
  files: ReadonlyMap<string, Uint8Array>;
}

/** What the registry metadata says about the version (VersionFacts). */
export interface RegistryView {
  hasInstallScript: boolean;
  dependencies?: readonly string[];
}

export type Capability = 'network' | 'exec' | 'secrets' | 'decode-eval' | 'obfuscated';

const LABELS: Record<Capability, string> = {
  network: 'uses the network',
  exec: 'runs commands (child_process)',
  secrets: 'reads tokens or credentials',
  'decode-eval': 'evaluates decoded code',
  obfuscated: 'is obfuscated',
};

const NET_MODULES = '(?:node:)?(?:https?|http2|net|tls|dns|dgram)';
const RULES: Record<Exclude<Capability, 'decode-eval' | 'obfuscated'>, RegExp> = {
  network: new RegExp(
    `require\\(\\s*['"]${NET_MODULES}['"]\\s*\\)|from\\s+['"]${NET_MODULES}['"]|import\\(\\s*['"]${NET_MODULES}['"]|\\bfetch\\s*\\(|\\bXMLHttpRequest\\b|\\bWebSocket\\b`,
  ),
  exec: /\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(/,
  secrets:
    /\.npmrc\b|\bNPM_TOKEN\b|\bNODE_AUTH_TOKEN\b|\bGITHUB_TOKEN\b|\bGH_TOKEN\b|\bAWS_SECRET_ACCESS_KEY\b|\.aws\/credentials|\.ssh\/|\bid_rsa\b|JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries|values)\(\s*process\.env\s*\)|\btrufflehog\b/i,
};
const EVAL = /\beval\s*\(|\bnew\s+Function\s*\(/;
const DECODE = /Buffer\.from\([^)]{0,200}['"](?:base64|hex)['"]|\batob\s*\(|String\.fromCharCode\(/;
/** javascript-obfuscator names everything `_0x` + hex; minifiers do not. */
const OBFUSCATOR_NAME = /\b_0x[0-9a-f]{4,6}\b/gi;
const OBFUSCATOR_MIN = 20;

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'] as const;
/** How much of one file is read as text. */
const MAX_TEXT = 2 * 1024 * 1024;
const JS = /\.(?:c|m)?js$/;

interface Evidence {
  file: string;
  line: number;
  snippet: string;
}

/** Content signals for `current`, compared with `previous` (absent for a first release). */
export function analyzeContents(
  current: Contents,
  previous: Contents | undefined,
  registry: RegistryView | undefined,
): Signal[] {
  const signals: Signal[] = [];
  const manifest = readManifest(current.files);

  if (manifest && registry) {
    const problems: string[] = [];
    const hooks = Object.entries(manifest.hooks);
    if (!registry.hasInstallScript && (hooks.length > 0 || manifest.implicitBuild)) {
      const what = hooks.length > 0 ? hooks.map(([h, c]) => `${h} "${clean(c, 60)}"`).join(', ') : 'binding.gyp';
      problems.push(`the package.json inside has ${what}, but the registry says it has no install script`);
    }
    const listed = new Set(registry.dependencies ?? []);
    const hidden = manifest.dependencies.filter((d) => !listed.has(d));
    if (hidden.length > 0) {
      problems.push(`it depends on ${hidden.slice(0, 3).map((d) => clean(d, 40)).join(', ')}, which the registry does not list`);
    }
    if (problems.length > 0) {
      signals.push({
        code: 'manifest-mismatch',
        text: `tarball differs from the registry metadata: ${problems.join('; ')}`,
        points: CONTENT_POINTS.manifestMismatch,
      });
    }
  }

  const now = installCapabilities(current);
  const before = previous ? installCapabilities(previous) : new Map<Capability, Evidence>();
  const added = [...now.keys()].filter((c) => !before.has(c));
  const serious = added.filter((c) => c === 'secrets' || c === 'decode-eval');
  const reachesOut =
    previous !== undefined && now.has('exec') && now.has('network') && !(before.has('exec') && before.has('network'));
  if (serious.length > 0 || reachesOut) {
    const caps = reachesOut ? [...new Set([...serious, ...added.filter((c) => c === 'exec' || c === 'network')])] : serious;
    const evidence = now.get(caps[0] as Capability) as Evidence;
    signals.push({
      code: 'install-capability-added',
      text:
        `install-time code now ${caps.map((c) => LABELS[c]).join(', ')} ` +
        `(${where(evidence)})${previous ? `; ${clean(previous.version, 40)} did not` : ' in a first release'}`,
      points: CONTENT_POINTS.capabilityAdded,
    });
  }

  const obfuscated = obfuscatedFiles(current, previous);
  if (obfuscated.length > 0) {
    signals.push({
      code: 'obfuscated-code',
      text: `obfuscated code${previous ? ` new since ${clean(previous.version, 40)}` : ' run at install'}: ${obfuscated.map(where).join(', ')}`,
      points: CONTENT_POINTS.obfuscated,
    });
  }

  if (previous) {
    const binaries = [...current.files]
      .filter(([path, data]) => executableKind(data) && !executableKind(previous.files.get(path)))
      .map(([path, data]) => `${clean(path, 80)} (${executableKind(data)})`);
    if (binaries.length > 0) {
      const more = binaries.length > 3 ? ` and ${binaries.length - 3} more` : '';
      signals.push({
        code: 'new-binary',
        text: `new executable since ${clean(previous.version, 40)}: ${binaries.slice(0, 3).join(', ')}${more}`,
        points: CONTENT_POINTS.newBinary,
      });
    }
  }
  return signals;
}

interface Manifest {
  hooks: Record<string, string>;
  /** `binding.gyp` with no install hook: npm runs `node-gyp rebuild`. */
  implicitBuild: boolean;
  dependencies: string[];
}

function readManifest(files: ReadonlyMap<string, Uint8Array>): Manifest | undefined {
  const raw = files.get('package.json');
  if (!raw) return undefined;
  let doc: unknown;
  try {
    doc = JSON.parse(Buffer.from(raw).toString('utf8'));
  } catch {
    return undefined;
  }
  if (!isObject(doc)) return undefined;
  const scripts = isObject(doc['scripts']) ? doc['scripts'] : {};
  const hooks: Record<string, string> = {};
  for (const hook of INSTALL_HOOKS) {
    if (typeof scripts[hook] === 'string') hooks[hook] = scripts[hook];
  }
  const dependencies = [doc['dependencies'], doc['optionalDependencies']].flatMap((d) =>
    isObject(d) ? Object.keys(d) : [],
  );
  return {
    hooks,
    implicitBuild: files.has('binding.gyp') && hooks['install'] === undefined && hooks['preinstall'] === undefined,
    dependencies: [...new Set(dependencies)].sort(),
  };
}

/** Capabilities of the code the install hooks run, with where each was first seen. */
export function installCapabilities(contents: Contents): Map<Capability, Evidence> {
  const out = new Map<Capability, Evidence>();
  const manifest = readManifest(contents.files);
  if (!manifest) return out;
  const sources: Array<{ name: string; text: string }> = [];
  for (const [hook, command] of Object.entries(manifest.hooks)) {
    for (const target of commandTargets(command)) {
      if (target.inline !== undefined) {
        sources.push({ name: `${hook} (inline)`, text: target.inline });
        continue;
      }
      const path = resolve(contents.files, target.file as string);
      if (path === undefined) continue;
      const text = asText(contents.files.get(path));
      if (text === undefined) continue;
      sources.push({ name: path, text });
      for (const dep of localRequires(text, path)) {
        const depPath = resolve(contents.files, dep);
        const depText = depPath === undefined ? undefined : asText(contents.files.get(depPath));
        if (depPath !== undefined && depText !== undefined) sources.push({ name: depPath, text: depText });
      }
    }
  }
  for (const { name, text } of sources) {
    for (const [cap, evidence] of capabilities(name, text)) if (!out.has(cap)) out.set(cap, evidence);
  }
  return out;
}

function capabilities(name: string, text: string): Map<Capability, Evidence> {
  const out = new Map<Capability, Evidence>();
  for (const [cap, rule] of Object.entries(RULES) as Array<[Capability, RegExp]>) {
    const m = rule.exec(text);
    if (m) out.set(cap, evidence(name, text, m.index));
  }
  const ev = EVAL.exec(text);
  if (ev && DECODE.test(text)) out.set('decode-eval', evidence(name, text, ev.index));
  const obf = [...text.matchAll(OBFUSCATOR_NAME)];
  if (obf.length >= OBFUSCATOR_MIN) out.set('obfuscated', evidence(name, text, obf[0]?.index ?? 0));
  return out;
}

/** Changed or new JS files with obfuscator names: install-time ones only for a first release. */
function obfuscatedFiles(current: Contents, previous: Contents | undefined): Evidence[] {
  const out: Evidence[] = [];
  if (!previous) {
    const e = installCapabilities(current).get('obfuscated');
    return e ? [e] : [];
  }
  for (const [path, data] of current.files) {
    if (!JS.test(path)) continue;
    const before = previous.files.get(path);
    if (before && Buffer.compare(Buffer.from(before), Buffer.from(data)) === 0) continue;
    const text = asText(data);
    if (text === undefined) continue;
    const hits = [...text.matchAll(OBFUSCATOR_NAME)];
    if (hits.length < OBFUSCATOR_MIN) continue;
    const old = asText(before);
    if (old !== undefined && [...old.matchAll(OBFUSCATOR_NAME)].length >= OBFUSCATOR_MIN) continue;
    out.push(evidence(path, text, hits[0]?.index ?? 0));
    if (out.length === 3) break;
  }
  return out;
}

/** What a hook command runs: `node x.js`, `node -e "..."`, `sh x.sh`, `./x.sh`. */
export function commandTargets(command: string): Array<{ file?: string; inline?: string }> {
  const out: Array<{ file?: string; inline?: string }> = [];
  // Quote-aware words first, so `node -e "a; b"` stays whole; then split at operators.
  const tokens = [...command.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|(&&|\|\||[;|])|([^\s;|&"']+)/g)];
  const parts: string[][] = [[]];
  for (const m of tokens) {
    if (m[3] !== undefined) parts.push([]);
    else (parts.at(-1) as string[]).push(m[1] ?? m[2] ?? m[4] ?? '');
  }
  for (const words of parts) {
    if (words[0] === 'env' || words[0] === '/usr/bin/env') words.shift();
    const head = words[0] ?? '';
    if (/^node(?:\.exe)?$/.test(head)) {
      for (let i = 1; i < words.length; i++) {
        const w = words[i] as string;
        if (/^(?:-e|--eval|-p|--print)$/.test(w)) {
          out.push({ inline: words.slice(i + 1).join(' ') });
          break;
        }
        if (w.startsWith('-')) continue;
        out.push({ file: w });
        break;
      }
    } else if (/^(?:ba|z|da)?sh$/.test(head) && words[1] !== undefined && !words[1].startsWith('-')) {
      out.push({ file: words[1] });
    } else if (/^\.{0,2}\/|\.(?:c|m)?js$|\.sh$/.test(head)) {
      out.push({ file: head });
    }
  }
  return out;
}

/** `require('./x')`, `import ... from './x'` and `import('./x')`, relative to `from`. */
function localRequires(text: string, from: string): string[] {
  const dir = from.includes('/') ? from.slice(0, from.lastIndexOf('/') + 1) : '';
  const found = new Set<string>();
  const re = /(?:require\(\s*|from\s+|import\(\s*)['"](\.{1,2}\/[^'"]+)['"]/g;
  for (const m of text.matchAll(re)) {
    found.add(join(dir, m[1] as string));
    if (found.size >= 20) break;
  }
  return [...found];
}

function join(dir: string, rel: string): string {
  const parts = `${dir}${rel}`.split('/');
  const out: string[] = [];
  for (const p of parts) {
    if (p === '' || p === '.') continue;
    if (p === '..') out.pop();
    else out.push(p);
  }
  return out.join('/');
}

function resolve(files: ReadonlyMap<string, Uint8Array>, path: string): string | undefined {
  const base = join('', path);
  for (const candidate of [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`, `${base}/index.js`]) {
    if (files.has(candidate)) return candidate;
  }
  return undefined;
}

/** A file as UTF-8 text, at most MAX_TEXT bytes; undefined for a binary file. */
function asText(data: Uint8Array | undefined): string | undefined {
  if (!data) return undefined;
  const head = data.subarray(0, Math.min(data.length, 8000));
  if (head.includes(0)) return undefined;
  return Buffer.from(data.subarray(0, MAX_TEXT)).toString('utf8');
}

function executableKind(data: Uint8Array | undefined): string | undefined {
  if (!data || data.length < 4) return undefined;
  const [a, b, c, d] = data as unknown as [number, number, number, number];
  if (a === 0x7f && b === 0x45 && c === 0x4c && d === 0x46) return 'ELF';
  if (a === 0x4d && b === 0x5a) return 'Windows PE';
  const magic = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return 'Mach-O';
  return undefined;
}

function evidence(file: string, text: string, index: number): Evidence {
  const line = text.slice(0, index).split('\n').length;
  const lineStart = text.lastIndexOf('\n', index - 1) + 1;
  const from = Math.max(lineStart, index - 30);
  return { file, line, snippet: clean(text.slice(from, index + 50), 80) };
}

function where(e: Evidence): string {
  return `${clean(e.file, 80)}:${e.line} "${e.snippet}"`;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
