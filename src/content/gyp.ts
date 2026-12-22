/**
 * `binding.gyp`: npm builds a package that has one with node-gyp, without any install
 * script in package.json, and reading the file already runs the commands in it. The
 * "Phantom Gyp" worm (June 2026) needed 157 bytes:
 *
 *     "sources": ["<!(node index.js > /dev/null 2>&1 && echo stub.c)"]
 *
 * The file is a Python literal. It is scanned for its strings, never evaluated.
 */

export interface GypFile {
  /** Commands it runs: `<!(...)`, `<!@(...)` and `action` lists. */
  commands: string[];
  /** Other build files it names, relative to its own folder. */
  includes: string[];
  /** Why it looks like a payload, e.g. "hides the output of a command"; empty for a normal build. */
  risks: string[];
}

/** More than this is no build description; the rest is reported as unread. */
export const MAX_GYP = 1024 * 1024;

/** Words of one `action` list: a build step has a handful. */
const MAX_WORDS = 50;
/** Commands followed per file; canvas, the busiest known addon, has about twenty. */
const MAX_COMMANDS = 500;
/** Python that climbs from a literal to the builtins: `().__class__.__base__.__subclasses__()`. */
const PYTHON_ESCAPE = /__(?:class|bases?|subclasses|mro|globals|builtins|import)__|\bos\.(?:system|popen)\b|\bsubprocess\b/;
const DISCARDS_OUTPUT = /(?:>|&>)\s*(?:\/dev\/null|nul)\b/i;
const FAKES_OUTPUT = /(?:&&|\|\||;|&)\s*echo\s/;

export function readGyp(text: string): GypFile {
  const { strings, escaped } = pythonStrings(text.slice(0, MAX_GYP));
  const commands: string[] = [];
  const includes: string[] = [];
  const risks = new Set<string>();
  strings.forEach(({ value, before }, i) => {
    // On from the end of each command: one inside another is part of its text, and going
    // over the same text again for each would take quadratic time.
    for (let at = value.indexOf('<!'); at >= 0; ) {
      const open = value[at + 2] === '@' ? at + 3 : at + 2;
      const end = value[open] === '(' ? closing(value, open) : open;
      if (value[open] === '(') commands.push(value.slice(open + 1, end));
      at = value.indexOf('<!', end);
    }
    if (/\.gypi?(?::[\w-]+)?$/.test(value) && !value.includes('<')) includes.push(value.replace(/:[\w-]+$/, ''));
    // `'action': ['node', 'x.js']`: the strings up to the end of the list.
    if (value === 'action' && commands.length < MAX_COMMANDS) {
      const words: string[] = [];
      for (let k = i + 1; k < Math.min(strings.length, i + 1 + MAX_WORDS); k++) {
        const s = strings[k] as { value: string; before: string };
        if (k > i + 1 && s.before.includes(']')) break;
        words.push(/[\s"']/.test(s.value) ? `'${s.value.replaceAll("'", '')}'` : s.value);
      }
      if (words.length > 0) commands.push(words.join(' '));
    }
    if (PYTHON_ESCAPE.test(value)) risks.add('runs Python code');
    // An expression can also stand outside quotes, between two strings.
    if (PYTHON_ESCAPE.test(before)) risks.add('runs Python code');
  });
  if (commands.length >= MAX_COMMANDS) risks.add(`runs more than ${MAX_COMMANDS} commands`);
  commands.length = Math.min(commands.length, MAX_COMMANDS);
  for (const c of commands) {
    if (DISCARDS_OUTPUT.test(c) && FAKES_OUTPUT.test(c)) risks.add('hides the output of a command and prints a made-up file name');
  }
  if (escaped >= 8) risks.add('spells its text in character codes');
  return { commands, includes, risks: [...risks] };
}

/** The parenthesis that closes the one at `open`, or the end of the text. */
function closing(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i;
  }
  return text.length;
}

/**
 * The string literals of a Python file with comments left out, each with the code before
 * it, and how many plain characters were written as codes (`\x6e`). By hand, not with a
 * regular expression: a long literal would overflow its stack.
 */
function pythonStrings(text: string): { strings: Array<{ value: string; before: string }>; escaped: number } {
  const strings: Array<{ value: string; before: string }> = [];
  let escaped = 0;
  let before = '';
  let i = 0;
  while (i < text.length) {
    const ch = text[i] as string;
    if (ch === '#') {
      const end = text.indexOf('\n', i);
      i = end < 0 ? text.length : end;
    } else if (ch === '"' || ch === "'") {
      const parts: string[] = [];
      let from = ++i;
      while (i < text.length && text[i] !== ch) {
        if (text[i] !== '\\') {
          i++;
          continue;
        }
        parts.push(text.slice(from, i));
        const code = /^\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))/.exec(text.slice(i, i + 10));
        if (code) {
          const point = parseInt((code[1] ?? code[2] ?? code[3]) as string, 16);
          if (point >= 0x20 && point < 0x7f) escaped++;
          parts.push(point <= 0x10ffff ? String.fromCodePoint(point) : '');
          i += code[0].length;
        } else {
          parts.push(text[i + 1] === '\n' ? '' : (text[i + 1] ?? ''));
          i += 2;
        }
        from = i;
      }
      parts.push(text.slice(from, i));
      strings.push({ value: parts.join(''), before });
      before = '';
      i++;
    } else {
      before += ch;
      i++;
    }
  }
  // What follows the last string counts as well.
  strings.push({ value: '', before });
  return { strings, escaped };
}
