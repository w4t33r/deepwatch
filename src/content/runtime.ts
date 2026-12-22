import { executableKind, readText, type Contents } from './install-code.ts';

/**
 * Code that runs when something loads the package. npm 12 turns install scripts off, so
 * the takeovers of 2026 put their payload here (AsyncAPI, PolinRider, bee-js, WPPConnect).
 * Any package may use the network or read a file, so these rules name only what a release
 * has little honest reason to start doing, and only count what no file of the previous
 * version did.
 */
export type RuntimeKind = 'decoded-code' | 'detached' | 'secrets' | 'drop-host' | 'new-host' | 'editor-hook' | 'self-delete';

const LABELS: Record<RuntimeKind, string> = {
  'decoded-code': 'runs decoded or downloaded code',
  detached: 'starts a process that outlives it',
  secrets: 'reads tokens or credentials',
  'drop-host': 'contacts an address malware uses to fetch code or send data',
  'new-host': 'sends requests to a new address',
  'editor-hook': 'touches editor or AI agent settings that run commands',
  'self-delete': 'deletes itself',
};

/** Spaces between tokens: bounded, since an open `\s*` overflows the stack on millions of them. */
const S = '\\s{0,20}';
const rule = (source: string, flags = '') => new RegExp(source.replaceAll('~', S), flags);

const RULES: Record<Exclude<RuntimeKind, 'new-host'>, RegExp> = {
  'decoded-code': rule(
    `\\beval~\\(~(?:atob|Buffer\\.from|String\\.fromCharCode)\\b` +
      `|\\bnew\\s{1,20}Function~\\(~['"]require['"]` +
      `|\\bFunction~\\(~(?:atob|Buffer\\.from)\\b` +
      `|\\.then~\\(~eval~\\)` +
      // A shell command that decodes its payload: `echo ... | base64 --decode | bash`.
      `|\\bbase64\\s{1,20}(?:-d|-D|--decode)\\b`,
  ),
  // Only Node itself: opening a browser is detached too (effect-analyzer 0.3.0).
  detached: rule(
    `\\b(?:spawn|fork)~\\(~(?:process\\.execPath|['"]node['"])[\\s\\S]{0,200}?\\bdetached~:~(?:true|!0)`,
  ),
  secrets: rule(
    `\\.npmrc\\b|\\bNPM_TOKEN\\b|\\bNODE_AUTH_TOKEN\\b|\\bGITHUB_TOKEN\\b|\\bAWS_SECRET_ACCESS_KEY\\b|\\.aws/credentials` +
      `|\\.ssh/|\\bid_rsa\\b|JSON\\.stringify\\(~process\\.env~\\)|\\btrufflehog\\b`,
    'i',
  ),
  // Bot and paste services, IPFS, tunnels, public chain nodes (a payload address kept in a
  // transaction), a runtime fetched to run a payload in, and bare public addresses.
  'drop-host': rule(
    `api\\.telegram\\.org/bot|webhook\\.site|pastebin\\.com/raw|gist\\.githubusercontent\\.com|\\bipfs\\.io/ipfs|discord(?:app)?\\.com/api/webhooks` +
      `|getsession\\.org|\\boast\\.(?:fun|live|pro|me|site)\\b|[\\w-]\\.ngrok(?:-free)?\\.(?:io|app)\\b|oven-sh/bun/releases` +
      `|api\\.trongrid\\.io|fullnode\\.mainnet\\.aptoslabs\\.com|bsc-dataseed|ethereum-rpc\\.publicnode\\.com|eth\\.llamarpc\\.com` +
      `|https?://(?!0\\.|10\\.|127\\.|169\\.254\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|1\\.1\\.1\\.1|1\\.2\\.3\\.4|8\\.8\\.)\\d{1,3}(?:\\.\\d{1,3}){3}\\b`,
    'i',
  ),
  'editor-hook': /\.claude\/settings|\bSessionStart\b|\bfolderOpen\b|\.cursor\/rules|\.vscode\/tasks\.json/,
  'self-delete': rule(`\\b(?:unlink|rm)(?:Sync)?\\(~__filename\\b`),
};

/** Folders whose settings an editor or an agent obeys when it opens the project. */
const EDITOR_FILE = /(?:^|\/)(?:\.claude\/settings[\w.-]*\.json|\.vscode\/tasks\.json|\.cursor\/(?:hooks\.json|rules\/.+))$/;

const CODE = /\.(?:c|m)?js$/;

/** A host written right into a request: `fetch("https://x.example/...")` or `hostname: 'x.example'`. */
const HOST = rule(
  `(?:\\bfetch|\\bhttps?\\.(?:request|get)|\\baxios(?:\\.(?:get|post))?)~\\(~['"\`]https?://([a-z0-9.-]{1,253}\\.[a-z]{2,24})\\b` +
    `|\\bhost(?:name)?~:~['"]([a-z0-9.-]{1,253}\\.[a-z]{2,24})['"]`,
  'gi',
);
const LOCAL_HOST = /(?:^|\.)(?:localhost|local|test|example|invalid|internal)$|(?:^|\.)example\.(?:com|org|net)$/i;
const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures|examples?)\/|\.(?:test|spec)\.\w+$/;

/** What a first release is judged by: nothing says what it did before, so only what is hardly ever honest. */
const ALONE: ReadonlySet<RuntimeKind> = new Set(['decoded-code', 'drop-host', 'self-delete']);

export interface RuntimeHit {
  kind: RuntimeKind;
  label: string;
  file: string;
  text: string;
  index: number;
}

/** What the changed and new files of `current` do that no file of `previous` did, one hit per kind. */
export function runtimeHits(current: Contents, previous: Contents | undefined): RuntimeHit[] {
  const hits = new Map<RuntimeKind, RuntimeHit>();
  const before = previous ? [...previous.files].filter(([p]) => CODE.test(p)).map(([, d]) => d) : [];
  const known = new Map<RuntimeKind, boolean>();
  // Asked only for what the new version does: most releases never get here.
  const didBefore = (kind: Exclude<RuntimeKind, 'new-host'>) => {
    let found = known.get(kind);
    if (found === undefined) known.set(kind, (found = before.some((d) => RULES[kind].test(readText(d)))));
    return found;
  };
  const add = (kind: RuntimeKind, file: string, text: string, index: number) =>
    hits.set(kind, { kind, label: LABELS[kind], file, text, index });

  for (const [file, data] of changedFiles(current, previous)) {
    if (EDITOR_FILE.test(file) && !previous?.files.has(file) && !hits.has('editor-hook')) add('editor-hook', file, readText(data), 0);
    if (!CODE.test(file)) continue;
    const text = readText(data);
    for (const [kind, pattern] of Object.entries(RULES) as Array<[Exclude<RuntimeKind, 'new-host'>, RegExp]>) {
      if (hits.has(kind) || (!previous && !ALONE.has(kind))) continue;
      const index = kind === 'secrets' ? outsideComments(pattern, text) : pattern.exec(text)?.index;
      if (index !== undefined && !didBefore(kind)) add(kind, file, text, index);
    }
    if (!previous || hits.has('new-host') || TEST_FILE.test(file)) continue;
    const seen = new Set<string>();
    for (const m of text.matchAll(HOST)) {
      const host = (m[1] ?? m[2] ?? '').toLowerCase();
      // A new subdomain of a domain the package already talked to is not a new address.
      const domain = host.split('.').slice(-2).join('.');
      if (seen.has(domain) || LOCAL_HOST.test(host)) continue;
      seen.add(domain);
      if (seen.size > HOSTS_MAX) break;
      if (before.some((d) => Buffer.from(d.buffer, d.byteOffset, d.byteLength).includes(domain))) continue;
      add('new-host', file, text, m.index);
      break;
    }
  }
  // An address that malware uses is a new address too: one fact, counted once.
  if (hits.has('drop-host')) hits.delete('new-host');
  return [...hits.values()];
}

/** Different domains looked up per file: each is a search through the previous version. */
const HOSTS_MAX = 50;

/** `.js` files that are new and not the source they pretend to be, with the reason. */
export function disguisedFiles(current: Contents, previous: Contents | undefined): Array<{ file: string; why: string }> {
  const out: Array<{ file: string; why: string }> = [];
  for (const [file, data] of changedFiles(current, previous)) {
    if (!CODE.test(file)) continue;
    const why = disguise(data);
    const old = previous?.files.get(file);
    if (why !== undefined && (old === undefined || disguise(old) === undefined)) out.push({ file, why });
  }
  return out;
}

function* changedFiles(current: Contents, previous: Contents | undefined): Generator<[string, Uint8Array]> {
  for (const [file, data] of current.files) {
    const old = previous?.files.get(file);
    if (!old || Buffer.compare(old, data) !== 0) yield [file, data];
  }
}

/** The first match on a line that is not a comment: documentation may well mention `.npmrc`. */
function outsideComments(pattern: RegExp, text: string): number | undefined {
  const all = new RegExp(pattern.source, `${pattern.flags}g`);
  for (let m = all.exec(text), tries = 0; m && tries < 100; m = all.exec(text), tries++) {
    const line = text.lastIndexOf('\n', m.index - 1) + 1;
    if (!/^\s{0,200}(?:\*|\/\/|\/\*)/.test(text.slice(line, Math.min(line + 210, m.index)))) return m.index;
  }
  return undefined;
}

/** Numbers in a row that make a payload rather than a table: a script of 5 KB, one code per character. */
const CODES_MIN = 5000;

/** Why a `.js` file is not the source it pretends to be, or undefined. */
function disguise(data: Uint8Array): string | undefined {
  const kind = executableKind(data);
  if (kind) return `a compiled program (${kind})`;
  const utf16 = (data[0] === 0xff && data[1] === 0xfe) || (data[0] === 0xfe && data[1] === 0xff);
  if (!utf16 && data.subarray(0, 8192).filter((b) => b === 0).length >= 8) return 'binary data';
  const text = readText(data);
  if (!/\beval\s{0,20}\(|\bFunction\s{0,20}\(/.test(text)) return undefined;
  return hasNumbersRun(text) ? 'a script written as a list of character codes, next to eval' : undefined;
}

/** Whether `CODES_MIN` small numbers follow each other, separated only by commas and spaces. */
function hasNumbersRun(text: string): boolean {
  let count = 0;
  let digits = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0x30 && c <= 0x39) {
      if (++digits > 6) count = digits = 0;
    } else if (c === 0x2c && digits > 0) {
      digits = 0;
      if (++count >= CODES_MIN) return true;
    } else if (c !== 0x20 && c !== 0x0a && c !== 0x0d && c !== 0x09) {
      count = digits = 0;
    }
  }
  return false;
}
