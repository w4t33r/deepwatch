import { clean } from '../text.ts';
import { MAX_GYP, readGyp } from './gyp.ts';

/**
 * The code a package runs when it is installed: what its install hooks name, and the
 * package's own files that code loads or starts, all the way down. Read as text, never
 * run. What cannot be followed is reported, so an unread hook never looks like a clean one.
 */

/** One version's files, from readTgz. */
export interface Contents {
  version: string;
  files: ReadonlyMap<string, Uint8Array>;
}

export interface Manifest {
  /** `preinstall`, `install` and `postinstall`. */
  hooks: Record<string, string>;
  /** Every script, for hooks that run another one (`npm run setup`). */
  scripts: Record<string, string>;
  main?: string;
  /** `binding.gyp` with no install hook: npm runs `node-gyp rebuild`. */
  implicitBuild: boolean;
  dependencies: string[];
}

export interface Source {
  /** The file, or `postinstall (inline)`. */
  name: string;
  text: string;
  shell: boolean;
}

export interface InstallCode {
  sources: Source[];
  /** What could not be read, safe to print, e.g. `postinstall runs setup.js, which is not in the package`. */
  unread: string[];
  /** Build files that look like a payload, with the reason (see gyp.ts). */
  riskyBuild: Array<{ file: string; why: string }>;
}

/** What one part of a command runs. `dir` is where a `cd` before it went, if anywhere. */
export interface Target {
  file?: string;
  /** What runs the file; absent when it is started directly (`./setup`). */
  runner?: 'node' | 'shell' | 'other';
  inline?: string;
  /** A script of the same package.json. */
  script?: string;
  dir?: string;
}

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'] as const;
/** Files followed per version. */
const MAX_FILES = 2000;
/** How much of one file is read as text: bundled payloads run to megabytes. */
const MAX_TEXT = 32 * 1024 * 1024;
const JS = /\.(?:c|m)?js$/;
const SHELL = /^(?:ba|z|da)?sh$/;
/** Words before the command itself: `cross-env A=1 node x.js`. */
const WRAPPERS = new Set(['env', 'cross-env', 'cross-env-shell', 'exec', 'command', 'time', 'sudo', 'nohup']);
/** Languages deepwatch has no rules for: their scripts are read as text, and named when that is not possible. */
const OTHER_RUNNERS = /^(?:python[\d.]*|py|perl|ruby|php|deno|tsx|ts-node|osascript|cscript|wscript)$/;
/** Code that starts other processes: strings naming the package's own scripts are followed too. */
export const STARTS_PROCESSES = /\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|\bworker_threads\b/;

const manifests = new WeakMap<Contents, { manifest: Manifest | undefined }>();
const codes = new WeakMap<Contents, InstallCode>();

export function readManifest(contents: Contents): Manifest | undefined {
  const known = manifests.get(contents);
  if (known) return known.manifest;
  const manifest = parseManifest(contents.files);
  manifests.set(contents, { manifest });
  return manifest;
}

function parseManifest(files: ReadonlyMap<string, Uint8Array>): Manifest | undefined {
  const doc = readJson(files.get('package.json'));
  if (!doc) return undefined;
  const scripts: Record<string, string> = Object.create(null);
  if (isObject(doc['scripts'])) {
    for (const [name, command] of Object.entries(doc['scripts'])) if (typeof command === 'string') scripts[name] = command;
  }
  const hooks: Record<string, string> = {};
  for (const hook of INSTALL_HOOKS) if (scripts[hook] !== undefined) hooks[hook] = scripts[hook];
  const dependencies = [doc['dependencies'], doc['optionalDependencies']].flatMap((d) =>
    isObject(d) ? Object.keys(d) : [],
  );
  return {
    hooks,
    scripts,
    ...(typeof doc['main'] === 'string' && { main: doc['main'] }),
    // `"gypfile": false` tells npm not to build (better-sqlite3 has prebuilt binaries).
    implicitBuild:
      files.has('binding.gyp') && doc['gypfile'] !== false && hooks['install'] === undefined && hooks['preinstall'] === undefined,
    dependencies: [...new Set(dependencies)].sort(),
  };
}

/** Everything the install hooks run, as far as it can be followed. */
export function installCode(contents: Contents): InstallCode {
  const known = codes.get(contents);
  if (known) return known;
  const code = follow(contents.files, readManifest(contents));
  codes.set(contents, code);
  return code;
}

function follow(files: ReadonlyMap<string, Uint8Array>, manifest: Manifest | undefined): InstallCode {
  const sources: Source[] = [];
  const unread = new Set<string>();
  const riskyBuild: InstallCode['riskyBuild'] = [];
  const seenFiles = new Set<string>();
  const seenScripts = new Set<string>();
  const queue: Array<{ path: string; shell: boolean }> = [];

  const enqueue = (path: string, shell = false) => {
    if (seenFiles.has(path)) return;
    if (seenFiles.size >= MAX_FILES) {
      unread.add(`its install code loads more than ${MAX_FILES} files`);
      return;
    }
    seenFiles.add(path);
    queue.push({ path, shell });
  };
  const loads = (text: string, dir: string) => {
    for (const path of loadedFiles(files, text, dir)) enqueue(path);
  };
  const runs = (hook: string, command: string) => {
    for (const target of commandTargets(command)) {
      const dir = target.dir ?? '';
      if (target.inline !== undefined) {
        sources.push({ name: `${hook} (inline)`, text: target.inline, shell: false });
        loads(target.inline, dir);
      } else if (target.script !== undefined) {
        // npm runs `pre<name>` and `post<name>` around a script.
        for (const name of [`pre${target.script}`, target.script, `post${target.script}`]) {
          const script = manifest?.scripts[name];
          if (script === undefined || seenScripts.has(name)) continue;
          seenScripts.add(name);
          runs(hook, script);
        }
      } else if (target.file !== undefined) {
        const path = resolveFile(files, dir, target.file);
        const shown = `${hook} runs ${clean(target.file, 80)}`;
        // A dependency's own files: that package is checked by itself.
        if (/(?:^|\/)node_modules\//.test(target.file)) continue;
        if (path === undefined) unread.add(`${shown}, which is not in the package`);
        else if (executableKind(files.get(path))) unread.add(`${shown}, a compiled program`);
        else if (target.runner === 'other') enqueue(path);
        else enqueue(path, target.runner ? target.runner === 'shell' : !JS.test(path) && isShellScript(files.get(path)));
      }
    }
  };

  const drain = (hook: string) => {
    for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
      const data = files.get(next.path) as Uint8Array;
      const text = readText(data);
      if (data.length > MAX_TEXT) unread.add(`only the first ${MAX_TEXT / 1024 / 1024} MB of ${clean(next.path, 80)} were read`);
      sources.push({ name: next.path, text, shell: next.shell });
      if (next.shell) for (const line of text.split('\n')) runs(hook, line);
      else loads(text, folderOf(next.path));
    }
  };

  for (const [hook, command] of Object.entries(manifest?.hooks ?? {})) {
    seenScripts.add(hook);
    runs(hook, command);
    drain(hook);
  }
  // Whether npm builds it by itself or a hook does: with a binding.gyp there is a build.
  if (manifest && (manifest.implicitBuild || Object.keys(manifest.hooks).length > 0) && files.has('binding.gyp')) {
    const builds = ['binding.gyp'];
    for (const path of builds) {
      const data = files.get(path) as Uint8Array;
      if (data.length > MAX_GYP) unread.add(`only the first ${MAX_GYP / 1024 / 1024} MB of ${clean(path, 80)} were read`);
      const gyp = readGyp(readText(data));
      for (const why of gyp.risks) riskyBuild.push({ file: path, why });
      for (const command of gyp.commands) {
        // gyp runs a command in the folder of the file.
        const dir = folderOf(path);
        runs(path, dir === '' ? command : `cd ${dir} && ${command}`);
      }
      drain(path);
      for (const include of gyp.includes) {
        const found = joinPath(folderOf(path), include);
        if (files.has(found) && !builds.includes(found) && builds.length < MAX_FILES) builds.push(found);
      }
    }
  }
  return { sources, unread: [...unread], riskyBuild };
}

/**
 * What a command runs: `node x.js`, `node -r ./a.js b.js`, `node -e "..."`, `sh x.sh`,
 * `./x.sh`, `npm run setup`, each after any `cd`. Commands of other packages
 * (`node-gyp rebuild`) are left out.
 */
export function commandTargets(command: string, from = ''): Target[] {
  const out: Target[] = [];
  let dir = from;
  const add = (t: Target) => out.push(dir === '' ? t : { ...t, dir });
  // Quote-aware words first, so `node -e "a; b"` stays whole; then split at operators.
  const tokens = [...command.matchAll(/((?:"(?:[^"\\]|\\.)*"|'[^']*'|[^\s;|&"'()])+)|(&&|\|\||[;|&()])/g)];
  const parts: string[][] = [[]];
  for (const m of tokens) {
    if (m[2] !== undefined) parts.push([]);
    else (parts.at(-1) as string[]).push(unquote(m[1] as string));
  }
  for (const words of parts) {
    while (words[0] !== undefined && (/^\w+=/.test(words[0]) || WRAPPERS.has(baseName(words[0])))) words.shift();
    const head = words[0] ?? '';
    const name = baseName(head).replace(/\.(?:exe|cmd)$/, '');
    if (name === 'cd') {
      if (words[1] !== undefined) dir = joinPath(dir, words[1]);
    } else if (name === 'node' || name === 'nodejs') {
      nodeTargets(words).forEach(add);
    } else if (SHELL.test(name)) {
      const inline = words.findIndex((w) => /^-[a-z]*c$/.test(w));
      const file = words.slice(1).find((w) => !w.startsWith('-'));
      if (inline > 0) out.push(...commandTargets(words[inline + 1] ?? '', dir));
      else if (file !== undefined) add({ file, runner: 'shell' });
    } else if (/^(?:npm|pnpm|yarn|bun)$/.test(name)) {
      const args = words.slice(1).filter((w) => !w.startsWith('-'));
      const run = args[0] === 'run' || args[0] === 'run-script';
      const what = run ? args[1] : args[0];
      if (what === undefined) continue;
      if (name === 'bun' && /\.(?:[cm]?[jt]s)$/.test(what)) add({ file: what, runner: 'node' });
      else if (run || name !== 'npm' || /^(?:test|start|stop|restart)$/.test(what)) add({ script: what });
    } else if (OTHER_RUNNERS.test(name)) {
      const file = words.slice(1).find((w) => /\.\w+$/.test(w) && !w.startsWith('-') && !w.includes('://'));
      if (file !== undefined) add({ file, runner: 'other' });
    } else if (/^\.{1,2}\/|\.(?:c|m)?js$|\.sh$/.test(head)) {
      add({ file: head });
    }
  }
  return out;
}

/** `node [options] [file]`: preloaded modules count as well as the main one. */
function nodeTargets(words: readonly string[]): Target[] {
  const out: Target[] = [];
  for (let i = 1; i < words.length; i++) {
    const w = words[i] as string;
    const preload = /^(?:-r|--require|--import|--loader|--experimental-loader)(?:=(.*))?$/.exec(w);
    const inline = /^(?:-e|--eval|-p|--print|-pe)(?:=(.*))?$/s.exec(w);
    if (preload) {
      const file = preload[1] ?? words[++i];
      if (file !== undefined && /^\.{1,2}\//.test(file)) out.push({ file, runner: 'node' });
    } else if (inline) {
      out.push({ inline: [...(inline[1] !== undefined ? [inline[1]] : []), ...words.slice(i + 1)].join(' ') });
      return out;
    } else if (!w.startsWith('-')) {
      out.push({ file: w, runner: 'node' });
      return out;
    }
  }
  return out;
}

/** The package's own files that `text`, running in or loaded from `dir`, loads or starts. */
function loadedFiles(files: ReadonlyMap<string, Uint8Array>, text: string, dir: string): Set<string> {
  const found = new Set<string>();
  const add = (path: string | undefined) => {
    if (path !== undefined && !executableKind(files.get(path))) found.add(path);
  };
  // No two `\s*` in a row: a file of spaces would take quadratic time.
  for (const m of text.matchAll(/(?:\brequire\s*\(\s*|\bfrom\s*|\bimport(?:\s*\(\s*|\s*))['"`](\.{1,2}(?:\/[^'"`]*)?)['"`]/g)) {
    add(resolveFile(files, dir, m[1] as string));
  }
  // `spawn('node', [path.join(__dirname, 'worker.js')])`: a script named in a string.
  if (STARTS_PROCESSES.test(text)) {
    for (const m of text.matchAll(/['"`]([\w@.][\w@./-]*\.(?:c|m)?js)['"`]/g)) {
      add(resolveFile(files, dir, m[1] as string) ?? resolveFile(files, '', m[1] as string));
    }
  }
  return found;
}

/** The file Node would load for `path` from `dir`: as is, with an extension, or a folder's main. */
function resolveFile(files: ReadonlyMap<string, Uint8Array>, dir: string, path: string): string | undefined {
  const base = joinPath(dir, path);
  if (base !== '') {
    for (const candidate of [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`]) if (files.has(candidate)) return candidate;
  }
  const within = base === '' ? '' : `${base}/`;
  const main = readJson(files.get(`${within}package.json`))?.['main'];
  const mains = typeof main === 'string' ? [main, `${main}.js`, `${main}/index.js`] : [];
  for (const candidate of [...mains, 'index.js', 'index.cjs', 'index.mjs']) {
    const full = joinPath(base, candidate);
    if (files.has(full)) return full;
  }
  return undefined;
}

/** `dir` + `path` inside the package; `..` never leaves it. */
function joinPath(dir: string, path: string): string {
  const out: string[] = [];
  for (const p of `${dir}/${path}`.split('/')) {
    if (p === '' || p === '.') continue;
    if (p === '..') out.pop();
    else out.push(p);
  }
  return out.join('/');
}

function folderOf(path: string): string {
  return path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
}

function baseName(path: string): string {
  return path.slice(path.lastIndexOf('/') + 1);
}

/** A shell word without its quotes: `"a b"` -> `a b`, `./"x".js` -> `./x.js`. */
function unquote(word: string): string {
  return word.replace(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g, (_, a: string | undefined, b: string | undefined) => a ?? b ?? '');
}

/** A file as UTF-8 text, whatever it holds: a NUL byte in a comment must not hide a script. */
export function readText(data: Uint8Array): string {
  return Buffer.from(data.buffer, data.byteOffset, Math.min(data.length, MAX_TEXT)).toString('utf8');
}

function isShellScript(data: Uint8Array | undefined): boolean {
  if (!data) return false;
  const first = readText(data.subarray(0, 200)).split('\n')[0] as string;
  return !first.startsWith('#!') || !/\bnode\b/.test(first);
}

export function executableKind(data: Uint8Array | undefined): string | undefined {
  if (!data || data.length < 4) return undefined;
  const [a, b, c, d] = data as unknown as [number, number, number, number];
  if (a === 0x7f && b === 0x45 && c === 0x4c && d === 0x46) return 'ELF';
  if (a === 0x4d && b === 0x5a) return 'Windows PE';
  const magic = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return 'Mach-O';
  return undefined;
}

function readJson(data: Uint8Array | undefined): Record<string, unknown> | undefined {
  if (!data) return undefined;
  try {
    const doc: unknown = JSON.parse(readText(data).replace(/^\uFEFF/, ''));
    return isObject(doc) ? doc : undefined;
  } catch {
    return undefined;
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
