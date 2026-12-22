import { clean } from '../text.ts';
import type { Signal } from '../types.ts';
import { executableKind, installCode, readManifest, readText, type Contents, type Source } from './install-code.ts';

/**
 * What a package's files do, read as text and never run. The checks compare a version
 * with the one before it: a package that has always downloaded its binary at install
 * time (esbuild, sharp) is not flagged, one that starts reading npm tokens is.
 */

export const CONTENT_POINTS = {
  integrityMismatch: 60,
  manifestMismatch: 50,
  capabilityAdded: 40,
  obfuscated: 30,
  newBinary: 25,
} as const;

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
/** What reaches out in a shell script; running commands is all a shell script does. */
const SHELL_NETWORK = /\b(?:curl|wget|nc|ncat)\s|\/dev\/tcp\//;
/** `new Function("return this")` is how bundlers find the global object. */
const EVAL = /\beval\s*\(|\bnew\s+Function\s*\((?!\s*(['"`])return this\1\s*\))/;
const DECODE = /Buffer\.from\([^)]{0,200}['"](?:base64|hex)['"]|\batob\s*\(|String\.fromCharCode\(/;
/** javascript-obfuscator names everything `_0x` + hex; minifiers do not. */
const OBFUSCATOR_NAME = /\b_0x[0-9a-f]{4,6}\b/gi;
const OBFUSCATOR_MIN = 20;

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
    const text = readText(data);
    const hits = [...text.matchAll(OBFUSCATOR_NAME)];
    if (hits.length < OBFUSCATOR_MIN) continue;
    if (before && [...readText(before).matchAll(OBFUSCATOR_NAME)].length >= OBFUSCATOR_MIN) continue;
    out.push(evidence(path, text, hits[0]?.index ?? 0));
    if (out.length === 3) break;
  }
  return out;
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
