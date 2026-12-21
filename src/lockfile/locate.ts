/**
 * Line numbers in a lockfile, best effort, for annotations on a pull request's diff.
 * Parsers read JSON and YAML without positions, so this searches the text instead.
 */
export class LineFinder {
  readonly #lines: string[];
  /** Index of the line that opens the `packages` section, where package entries start. */
  readonly #packages: number;

  constructor(text: string) {
    this.#lines = text.split(/\r?\n/);
    this.#packages = Math.max(0, this.#lines.findIndex((l) => /^\s*"?packages"?\s*:/.test(l)));
  }

  /**
   * Where a package sits: the line with one of `urls` (the copy a lockfile signal is
   * about, which is the line a pull request changed), else the line that opens its entry,
   * found by its install path or key (`node_modules/a`, `a@1.0.0`, a Yarn 1 header spec).
   */
  line(path: string | undefined, urls: readonly string[] = []): number | undefined {
    for (const url of urls) {
      const at = this.#lines.findIndex((l) => url !== '' && l.includes(url));
      if (at !== -1) return at + 1;
    }
    if (path === undefined || path === '') return undefined;
    // A Yarn 1 path lists every spec of the entry; the header has them in the same order.
    const key = path.split(', ')[0] as string;
    // The key as a whole word: `a@1.0.0` must not match inside `ba@1.0.0`.
    const word = new RegExp(`(^|[\\s"'])${escapeRegExp(key)}(?=["'\\s:(,]|$)`);
    for (const from of [this.#packages, 0]) {
      const at = this.#lines.findIndex((l, i) => i >= from && word.test(l));
      if (at !== -1) return at + 1;
    }
    return undefined;
  }
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
