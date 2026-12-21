/**
 * C0 and C1 control characters (terminal escape sequences start with one), plus the
 * zero-width, invisible and bidi characters that make text read differently than it is
 * (U+200B-U+200F, U+202A-U+202E, U+2060-U+2069).
 */
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069]/g;

/**
 * Make text from outside (a lockfile, the registry, an advisory) safe to print: unsafe
 * characters become spaces, whitespace collapses, and with `max` it is shortened to at
 * most that many characters.
 */
export function clean(text: string, max?: number): string {
  const out = text.replace(UNSAFE, ' ').replace(/\s+/g, ' ').trim();
  return max !== undefined && out.length > max ? `${out.slice(0, Math.max(0, max - 3))}...` : out;
}
