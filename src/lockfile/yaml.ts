import { InputError } from '../errors.ts';

export type YamlValue = string | boolean | null | YamlValue[] | { [key: string]: YamlValue };

interface Line {
  /** 1-based, for error messages. */
  no: number;
  indent: number;
  text: string;
}

/**
 * A strict parser for the YAML that pnpm and Yarn write into lockfiles: block mappings
 * and sequences, quoted keys, one-line flow collections, quoted and block scalars, and
 * plain scalars continued on deeper lines. Scalars stay strings except true, false and
 * null. Anchors, aliases, tags, tabs in indentation and duplicate keys are rejected
 * with an InputError: a lockfile that parses differently than the package manager
 * reads it could hide a package, so anything unexpected stops the scan.
 */
export function parseYaml(source: string, what = 'YAML'): YamlValue {
  const docs = parseYamlDocuments(source, what);
  if (docs.length > 1) throw new InputError(`${what}: expected one YAML document, found ${docs.length}`);
  return docs[0] ?? null;
}

/**
 * Every document of a YAML stream: `---` at column 0 starts a new one, `...` ends
 * one. Documents with no content are left out.
 */
export function parseYamlDocuments(source: string, what = 'YAML'): YamlValue[] {
  const docs: Line[][] = [[]];
  source.split(/\r?\n/).forEach((raw, i) => {
    const marker = /^(---|\.\.\.)(\s+#.*)?\s*$/.exec(raw);
    if (marker) {
      if (docs.at(-1)!.length > 0) docs.push([]);
      return;
    }
    if (raw.startsWith('---') || raw.startsWith('...')) {
      throw new InputError(`${what}: line ${i + 1}: content after a document marker is not supported`);
    }
    const body = raw.replace(/^ */, '');
    if (body === '' || body.startsWith('#')) return;
    if (body.startsWith('\t')) throw new InputError(`${what}: line ${i + 1}: tab in indentation`);
    docs.at(-1)!.push({ no: i + 1, indent: raw.length - body.length, text: body.replace(/\s+$/, '') });
  });
  return docs.filter((lines) => lines.length > 0).map((lines) => new YamlParser(lines, what).parse());
}

class YamlParser {
  readonly #lines: Line[];
  readonly #what: string;
  #at = 0;

  constructor(lines: Line[], what: string) {
    this.#lines = lines;
    this.#what = what;
  }

  parse(): YamlValue {
    if (this.#lines.length === 0) return null;
    const value = this.#block(this.#lines[0]!.indent);
    const extra = this.#lines[this.#at];
    if (extra) this.#fail(extra.no, 'unexpected indentation');
    return value;
  }

  #block(indent: number): YamlValue {
    const line = this.#lines[this.#at]!;
    return isSeqItem(line.text) ? this.#sequence(indent) : this.#mapping(indent);
  }

  #mapping(indent: number): { [key: string]: YamlValue } {
    const out: { [key: string]: YamlValue } = {};
    for (let line = this.#peek(); line && line.indent === indent; line = this.#peek()) {
      if (isSeqItem(line.text)) break;
      const { key, rest } = this.#splitKey(line);
      if (Object.hasOwn(out, key)) this.#fail(line.no, `duplicate key "${key}"`);
      this.#at++;
      out[key] = this.#valueAfterKey(rest, indent, line);
    }
    const next = this.#peek();
    if (next && next.indent > indent) this.#fail(next.no, 'unexpected indentation');
    return out;
  }

  #sequence(indent: number): YamlValue[] {
    const out: YamlValue[] = [];
    for (let line = this.#peek(); line && line.indent === indent && isSeqItem(line.text); line = this.#peek()) {
      const rest = line.text.slice(1).replace(/^ +/, '');
      if (rest === '') {
        this.#at++;
        const next = this.#peek();
        out.push(next && next.indent > indent ? this.#block(next.indent) : null);
        continue;
      }
      // "- key: value" opens a mapping whose keys line up with "key".
      if (this.#looksLikeKey(rest)) {
        line.indent += line.text.length - rest.length;
        line.text = rest;
        out.push(this.#mapping(line.indent));
        continue;
      }
      this.#at++;
      out.push(this.#inline(rest, indent, line));
    }
    return out;
  }

  #valueAfterKey(rest: string, indent: number, line: Line): YamlValue {
    if (rest !== '') return this.#inline(rest, indent, line);
    const next = this.#peek();
    if (next && next.indent > indent) return this.#block(next.indent);
    if (next && next.indent === indent && isSeqItem(next.text)) return this.#sequence(indent);
    return null;
  }

  /** A value written after "key:" or "- "; may continue on lines deeper than `indent`. */
  #inline(text: string, indent: number, line: Line): YamlValue {
    const first = text[0];
    if (first === '&' || first === '*' || first === '!') {
      this.#fail(line.no, 'anchors, aliases and tags are not supported');
    }
    if (first === '|' || first === '>') return this.#blockScalar(text, indent, line);
    let full = text;
    if (first === '{' || first === '[' || first === '"' || first === "'") {
      while (!balanced(full) && this.#peek() && this.#peek()!.indent > indent) {
        full += ' ' + this.#lines[this.#at++]!.text;
      }
      return new FlowParser(full, (msg) => this.#fail(line.no, msg)).parseAll();
    }
    full = stripComment(full);
    while (this.#peek() && this.#peek()!.indent > indent) {
      const next = this.#lines[this.#at]!;
      // A deeper "key: value" here is a mis-indented entry, not more text: swallowing
      // it into a string would hide whatever it describes.
      if (this.#looksLikeKey(next.text)) this.#fail(next.no, 'unexpected indentation');
      full += ' ' + stripComment(next.text);
      this.#at++;
    }
    return plainScalar(full);
  }

  #blockScalar(header: string, indent: number, line: Line): string {
    const m = /^([|>])([+-]?)$/.exec(header);
    if (!m) this.#fail(line.no, `unsupported block scalar header "${header}"`);
    const parts: string[] = [];
    while (this.#peek() && this.#peek()!.indent > indent) parts.push(this.#lines[this.#at++]!.text);
    const text = m![1] === '|' ? parts.join('\n') : parts.join(' ');
    return m![2] === '-' ? text : `${text}\n`;
  }

  #splitKey(line: Line): { key: string; rest: string } {
    const t = line.text;
    if (t[0] === '"' || t[0] === "'") {
      const end = quotedEnd(t, 0);
      if (end === -1 || t[end + 1] !== ':') this.#fail(line.no, 'bad quoted key');
      const key = new FlowParser(t.slice(0, end + 1), (msg) => this.#fail(line.no, msg)).parseAll();
      return { key: String(key), rest: t.slice(end + 2).replace(/^ +/, '') };
    }
    const sep = t.indexOf(': ');
    if (sep !== -1) return { key: t.slice(0, sep), rest: t.slice(sep + 2).replace(/^ +/, '') };
    if (t.endsWith(':')) return { key: t.slice(0, -1), rest: '' };
    return this.#fail(line.no, `expected "key: value", got "${t.slice(0, 40)}"`);
  }

  #looksLikeKey(text: string): boolean {
    if (text[0] === '"' || text[0] === "'") {
      const end = quotedEnd(text, 0);
      return end !== -1 && text[end + 1] === ':';
    }
    if (text[0] === '{' || text[0] === '[') return false;
    return text.includes(': ') || text.endsWith(':');
  }

  #peek(): Line | undefined {
    return this.#lines[this.#at];
  }

  #fail(no: number, message: string): never {
    throw new InputError(`${this.#what}: line ${no}: ${message}`);
  }
}

/** Flow collections and quoted scalars on one (joined) line. */
class FlowParser {
  #i = 0;
  readonly #s: string;
  readonly #fail: (msg: string) => never;

  constructor(s: string, fail: (msg: string) => never) {
    this.#s = s;
    this.#fail = fail;
  }

  parseAll(): YamlValue {
    const v = this.#value(false);
    this.#space();
    const tail = this.#s.slice(this.#i);
    if (tail !== '' && !tail.startsWith('#')) this.#fail(`unexpected "${tail.slice(0, 20)}"`);
    return v;
  }

  #value(inFlow: boolean): YamlValue {
    this.#space();
    const c = this.#s[this.#i];
    if (c === '{') return this.#map();
    if (c === '[') return this.#list();
    if (c === '"' || c === "'") return this.#quoted();
    if (c === '&' || c === '*' || c === '!') this.#fail('anchors, aliases and tags are not supported');
    const start = this.#i;
    while (this.#i < this.#s.length) {
      const ch = this.#s[this.#i]!;
      if (inFlow && (ch === ',' || ch === '}' || ch === ']')) break;
      if (inFlow && ch === ':' && this.#s[this.#i + 1] === ' ') break;
      this.#i++;
    }
    return plainScalar(this.#s.slice(start, this.#i).trim());
  }

  #map(): { [key: string]: YamlValue } {
    const out: { [key: string]: YamlValue } = {};
    this.#i++;
    for (;;) {
      this.#space();
      if (this.#s[this.#i] === '}') {
        this.#i++;
        return out;
      }
      const key = String(this.#value(true));
      this.#space();
      if (this.#s[this.#i] !== ':') this.#fail('expected ":" in flow mapping');
      this.#i++;
      if (Object.hasOwn(out, key)) this.#fail(`duplicate key "${key}"`);
      out[key] = this.#value(true);
      this.#space();
      if (this.#s[this.#i] === ',') this.#i++;
      else if (this.#s[this.#i] !== '}') this.#fail('expected "," or "}"');
    }
  }

  #list(): YamlValue[] {
    const out: YamlValue[] = [];
    this.#i++;
    for (;;) {
      this.#space();
      if (this.#s[this.#i] === ']') {
        this.#i++;
        return out;
      }
      out.push(this.#value(true));
      this.#space();
      if (this.#s[this.#i] === ',') this.#i++;
      else if (this.#s[this.#i] !== ']') this.#fail('expected "," or "]"');
    }
  }

  #quoted(): string {
    const end = quotedEnd(this.#s, this.#i);
    if (end === -1) this.#fail('unterminated quoted string');
    const body = this.#s.slice(this.#i + 1, end);
    const single = this.#s[this.#i] === "'";
    this.#i = end + 1;
    return single ? body.replaceAll("''", "'") : unescapeDouble(body, this.#fail);
  }

  #space(): void {
    while (this.#s[this.#i] === ' ') this.#i++;
  }
}

/** Index of the closing quote of the string opening at `start`, or -1. */
function quotedEnd(s: string, start: number): number {
  const q = s[start];
  for (let i = start + 1; i < s.length; i++) {
    if (q === '"' && s[i] === '\\') {
      i++;
      continue;
    }
    if (s[i] === q) {
      if (q === "'" && s[i + 1] === "'") {
        i++;
        continue;
      }
      return i;
    }
  }
  return -1;
}

/** Whether quotes and brackets are closed, so a flow value is complete. */
function balanced(s: string): boolean {
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '"' || c === "'") {
      const end = quotedEnd(s, i);
      if (end === -1) return false;
      i = end;
    } else if (c === '{' || c === '[') depth++;
    else if (c === '}' || c === ']') depth--;
  }
  return depth <= 0;
}

const ESCAPES: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', n: '\n', t: '\t', r: '\r', '0': '\0' };

function unescapeDouble(body: string, fail: (msg: string) => never): string {
  return body.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g, (_, e: string) => {
    if (e.length > 1) return String.fromCharCode(parseInt(e.slice(1), 16));
    const v = ESCAPES[e];
    return v ?? fail(`unsupported escape "\\${e}"`);
  });
}

function plainScalar(text: string): YamlValue {
  if (text === 'true') return true;
  if (text === 'false') return false;
  if (text === 'null' || text === '~' || text === '') return null;
  return text;
}

function stripComment(text: string): string {
  const at = text.indexOf(' #');
  return at === -1 ? text : text.slice(0, at).replace(/\s+$/, '');
}

function isSeqItem(text: string): boolean {
  return text === '-' || text.startsWith('- ');
}
