import { clean } from '../text.ts';
import type { Signal } from '../types.ts';
import { executableKind, installCode, readManifest, readText, type Contents, type Source } from './install-code.ts';
import { disguisedFiles, runtimeHits, type RuntimeKind } from './runtime.ts';

/**
 * What a package's files do, read as text and never run. The checks compare a version
 * with the one before it: a package that has always downloaded its binary at install
 * time (esbuild, sharp) is not flagged, one that starts reading npm tokens is.
 */

export const CONTENT_POINTS = {
  integrityMismatch: 60,
  manifestMismatch: 50,
  capabilityAdded: 40,
  riskyBuildFile: 40,
  runtimeCapability: 30,
  /** Two kinds or more at once: enough without the release being fresh. */
  runtimeCapabilities: 50,
  disguisedFile: 30,
  obfuscated: 30,
  newBinary: 25,
} as const;

/** What the registry metadata says about the version (VersionFacts). */
export interface RegistryView {
  hasInstallScript: boolean;
  dependencies?: readonly string[];
}

export type Capability = 'network' | 'exec' | 'secrets' | 'decode-eval' | 'obfuscated' | 'editor-hook' | 'self-delete';

const LABELS: Record<Capability, string> = {
  network: 'uses the network',
  exec: 'runs commands (child_process)',
  secrets: 'reads tokens or credentials',
  'decode-eval': 'evaluates decoded code',
  obfuscated: 'is obfuscated',
  'editor-hook': 'touches editor or AI agent settings that run commands',
  'self-delete': 'deletes itself',
};

const NET_MODULES = '(?:node:)?(?:https?|http2|net|tls|dns|dgram)';
const RULES: Record<Exclude<Capability, 'decode-eval' | 'obfuscated'>, RegExp> = {
  network: new RegExp(
    `require\\(\\s*['"]${NET_MODULES}['"]\\s*\\)|from\\s+['"]${NET_MODULES}['"]|import\\(\\s*['"]${NET_MODULES}['"]|\\bfetch\\s*\\(|\\bXMLHttpRequest\\b|\\bWebSocket\\b`,
  ),
  exec: /\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(/,
  secrets:
    /\.npmrc\b|\bNPM_TOKEN\b|\bNODE_AUTH_TOKEN\b|\bGITHUB_TOKEN\b|\bGH_TOKEN\b|\bAWS_SECRET_ACCESS_KEY\b|\.aws\/credentials|\.ssh\/|\bid_rsa\b|JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries|values)\(\s*process\.env\s*\)|\btrufflehog\b/i,
  // Settings that run a command when a project is opened: the worms of 2026 come back this way.
  'editor-hook': /\.claude\/settings|\bSessionStart\b|\bfolderOpen\b|\.cursor\/rules|\.vscode\/tasks\.json/,
  // As the dropper of the axios takeover did, to leave a clean package behind.
  'self-delete': /\b(?:unlink|rm)(?:Sync)?\(\s*__filename\b/,
};
/** What reaches out in a shell script; running commands is all a shell script does. */
const SHELL_NETWORK = /\b(?:curl|wget|nc|ncat)\s|\/dev\/tcp\//;
/** `new Function("return this")` is how bundlers find the global object. */
const EVAL = /\beval\s*\(|\bnew\s+Function\s*\((?!\s*(['"`])return this\1\s*\))/;
const DECODE = /Buffer\.from\([^)]{0,200}['"](?:base64|hex)['"]|\batob\s*\(|String\.fromCharCode\(/;
/** javascript-obfuscator names everything `_0x` + hex; minifiers do not. */
const OBFUSCATOR_NAME = /\b_0x[0-9a-f]{4,6}\b/gi;
const OBFUSCATOR_MIN = 20;
/**
 * Code pushed out of sight, past the edge of an editor or a diff: 150 spaces or more with
 * code after them. The length is fixed, and `wideGap` walks the rest: an open-ended
 * `{150,}` overflows the regular expression stack on a file with millions of spaces. The
 * lookbehind tries each run once, from its start.
 */
const GAP_START = /(?<![^\S\r\n])[^\S\r\n]{150}/g;
const NOT_SPACE = /[\S\r\n]/g;
/** Bundlers indent short lines that deep (eslint-plugin-import): at the start of a line, only a long one counts. */
const INDENTED_MIN = 500;
/**
 * Characters that show nothing: zero-width ones, variation selectors, tags, Hangul
 * fillers. Text has a few (an emoji has one or two, a flag six); a long run is data,
 * which a short decoder turns into code.
 */
const INVISIBLE_CLASS =
  '[\\u034f\\u115f\\u1160\\u180b-\\u180f\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u206f\\u3164\\ufe00-\\ufe0f\\ufeff\\uffa0\\u{e0000}-\\u{e0fff}]';
const INVISIBLE = new RegExp(INVISIBLE_CLASS, 'gu');
const INVISIBLE_RUN = new RegExp(`(?<!${INVISIBLE_CLASS})${INVISIBLE_CLASS}{16}`, 'u');

/** Capabilities install-time code has no business gaining, each on its own. */
const SERIOUS: ReadonlySet<Capability> = new Set(['secrets', 'decode-eval', 'editor-hook', 'self-delete']);

/** The same fact in install-time and in import-time code counts once. */
const SAME_AS: Partial<Record<RuntimeKind, Capability>> = {
  'decoded-code': 'decode-eval',
  secrets: 'secrets',
  'editor-hook': 'editor-hook',
  'self-delete': 'self-delete',
};

const JS = /\.(?:c|m)?js$/;

interface Evidence {
  file: string;
  line: number;
  snippet: string;
  /** How the code is kept out of sight, if it is. */
  note?: string;
}

/** Content signals for `current`, compared with `previous` (absent for a first release). */
export function analyzeContents(
  current: Contents,
  previous: Contents | undefined,
  registry: RegistryView | undefined,
): Signal[] {
  const signals: Signal[] = [];
  const manifest = readManifest(current);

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
  const serious = added.filter((c) => SERIOUS.has(c));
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

  const known = new Set(previous ? installCode(previous).riskyBuild.map((r) => r.why) : []);
  const builds = installCode(current).riskyBuild.filter((r) => !known.has(r.why));
  if (builds.length > 0) {
    signals.push({
      code: 'risky-build-file',
      text: `${clean((builds[0] as { file: string }).file, 80)} ${builds.map((r) => r.why).join(', ')}; npm runs it at install without an install script`,
      points: CONTENT_POINTS.riskyBuildFile,
    });
  }

  const hits = runtimeHits(current, previous).filter((h) => !serious.includes(SAME_AS[h.kind] as Capability));
  if (hits.length > 0) {
    signals.push({
      code: 'runtime-capability-added',
      text:
        `code in the package now ${hits.slice(0, 3).map((h) => `${h.label} (${where(evidence(h.file, h.text, h.index))})`).join(', ')}` +
        `${hits.length > 3 ? ` and ${hits.length - 3} more` : ''}${previous ? `; ${clean(previous.version, 40)} did not` : ', in a first release'}`,
      points: hits.length > 1 ? CONTENT_POINTS.runtimeCapabilities : CONTENT_POINTS.runtimeCapability,
    });
  }

  const disguised = disguisedFiles(current, previous);
  if (disguised.length > 0) {
    signals.push({
      code: 'disguised-file',
      text: `not the source it is named as: ${disguised.slice(0, 3).map((d) => `${clean(d.file, 80)} is ${d.why}`).join(', ')}`,
      points: CONTENT_POINTS.disguisedFile,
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
      .filter(([path, data]) => !JS.test(path) && executableKind(data) && !executableKind(previous.files.get(path)))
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

/** Capabilities of the code the install hooks run, with where each was first seen. */
export function installCapabilities(contents: Contents): Map<Capability, Evidence> {
  const out = new Map<Capability, Evidence>();
  for (const source of installCode(contents).sources) {
    for (const [cap, evidence] of capabilities(source)) if (!out.has(cap)) out.set(cap, evidence);
  }
  return out;
}

function capabilities({ name, text, shell }: Source): Map<Capability, Evidence> {
  const out = new Map<Capability, Evidence>();
  for (const [cap, rule] of Object.entries(RULES) as Array<[Capability, RegExp]>) {
    const m = rule.exec(text);
    if (m) out.set(cap, evidence(name, text, m.index));
  }
  if (shell) {
    const m = SHELL_NETWORK.exec(text);
    if (m) {
      out.set('network', evidence(name, text, m.index));
      out.set('exec', evidence(name, text, m.index));
    }
  }
  const ev = EVAL.exec(text);
  if (ev && DECODE.test(text)) out.set('decode-eval', evidence(name, text, ev.index));
  const [obfuscated] = obfuscation(name, text).values();
  if (obfuscated) out.set('obfuscated', obfuscated);
  return out;
}

/** Each way `text` hides what it does, with where: obfuscator names, or code out of sight. */
function obfuscation(file: string, text: string): Map<string, Evidence> {
  const out = new Map<string, Evidence>();
  const names = [...text.matchAll(OBFUSCATOR_NAME)];
  if (names.length >= OBFUSCATOR_MIN) out.set('names', evidence(file, text, names[0]?.index ?? 0));
  const gap = wideGap(text);
  if (gap) out.set('gap', { ...evidence(file, text, gap.end), note: `after ${gap.end - gap.start} spaces` });
  const invisible = INVISIBLE_RUN.exec(text);
  if (invisible) out.set('invisible', { ...evidence(file, text, invisible.index), note: 'invisible characters' });
  return out;
}

/** The first run of 150 spaces or more between code, or before a long line of it. */
function wideGap(text: string): { start: number; end: number } | undefined {
  GAP_START.lastIndex = 0;
  for (let m = GAP_START.exec(text); m; m = GAP_START.exec(text)) {
    NOT_SPACE.lastIndex = GAP_START.lastIndex;
    const next = NOT_SPACE.exec(text);
    if (!next) return undefined;
    const before = text[m.index - 1];
    const indent = before === undefined || before === '\n' || before === '\r';
    const code = text.slice(next.index, next.index + INDENTED_MIN);
    if (indent ? code.length === INDENTED_MIN && !/[\r\n]/.test(code) : !/^[\r\n]/.test(code)) {
      return { start: m.index, end: next.index };
    }
    GAP_START.lastIndex = next.index;
  }
  return undefined;
}

/** Changed or new JS files obfuscated in a way they were not: install-time ones only for a first release. */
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
    const found = obfuscation(path, readText(data));
    if (found.size === 0) continue;
    const known = before ? obfuscation(path, readText(before)) : undefined;
    const added = [...found].find(([kind]) => !known?.has(kind));
    if (!added) continue;
    out.push(added[1]);
    if (out.length === 3) break;
  }
  return out;
}

function evidence(file: string, text: string, index: number): Evidence {
  const line = text.slice(0, index).split('\n').length;
  const lineStart = text.lastIndexOf('\n', index - 1) + 1;
  const from = Math.max(lineStart, index - 30);
  return { file, line, snippet: clean(text.slice(from, index + 50).replace(INVISIBLE, ''), 80) };
}

function where(e: Evidence): string {
  return `${clean(e.file, 80)}:${e.line} "${e.snippet}"${e.note ? ` (${e.note})` : ''}`;
}
