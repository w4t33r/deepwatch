import { gunzipSync } from 'node:zlib';

/**
 * A reader for npm package tarballs (gzipped ustar, with pax and GNU long names). It only
 * reads: nothing is written to disk, and paths are kept as strings, never resolved
 * against a real folder. Limits keep a hostile archive (a gzip bomb, millions of
 * entries) from exhausting memory.
 */

export interface TarLimits {
  /** Bytes after gunzip. */
  maxUnpacked: number;
  maxEntries: number;
}

export const DEFAULT_LIMITS: TarLimits = { maxUnpacked: 128 * 1024 * 1024, maxEntries: 20_000 };

/** A tarball deepwatch refuses to read: too big, too many entries, or not a tar.gz. */
export class TarError extends Error {
  override name = 'TarError';
}

/**
 * Regular files by path, with the first path segment dropped as npm does (`package/`).
 * Later entries of the same path win, as when extracting. Other entry types are skipped.
 */
export function readTgz(bytes: Uint8Array, limits: TarLimits = DEFAULT_LIMITS): Map<string, Uint8Array> {
  let tar: Buffer;
  try {
    tar = gunzipSync(bytes, { maxOutputLength: limits.maxUnpacked });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    throw new TarError(
      code === 'ERR_BUFFER_TOO_LARGE' || err instanceof RangeError
        ? `more than ${Math.round(limits.maxUnpacked / 1024 / 1024)} MB unpacked`
        : `not a gzip file: ${(err as Error).message}`,
    );
  }

  const files = new Map<string, Uint8Array>();
  let entries = 0;
  let longName: string | undefined;
  let paxPath: string | undefined;
  let paxSize: number | undefined;
  let at = 0;
  while (at + 512 <= tar.length) {
    const header = tar.subarray(at, at + 512);
    if (header.every((b) => b === 0)) break;
    if (++entries > limits.maxEntries) throw new TarError(`more than ${limits.maxEntries} entries`);
    if (!checksumOk(header)) throw new TarError(`bad header checksum at byte ${at}`);

    const type = String.fromCharCode(header[156] as number);
    const size = paxSize ?? octal(header.subarray(124, 136));
    const start = at + 512;
    const end = start + size;
    if (end > tar.length) throw new TarError('truncated archive');
    const data = tar.subarray(start, end);
    at = start + Math.ceil(size / 512) * 512;

    if (type === 'L') {
      longName = text(data);
      continue;
    }
    if (type === 'x') {
      const pax = parsePax(text(data));
      paxPath = pax.path;
      paxSize = pax.size;
      continue;
    }
    if (type === 'g') continue;

    const magic = text(header.subarray(257, 262));
    const prefix = magic === 'ustar' ? text(header.subarray(345, 500)) : '';
    const plain = text(header.subarray(0, 100));
    const path = paxPath ?? longName ?? (prefix ? `${prefix}/${plain}` : plain);
    longName = undefined;
    paxPath = undefined;
    paxSize = undefined;

    if (type !== '0' && type !== '\0' && type !== '7') continue;
    const inPackage = stripFirstSegment(path);
    if (inPackage !== '') files.set(inPackage, data);
  }
  return files;
}

/**
 * `package/lib/a.js` -> `lib/a.js`. `.` and empty segments are dropped and `..` goes up,
 * never above the top: no path can point outside the package.
 */
function stripFirstSegment(path: string): string {
  const parts: string[] = [];
  for (const p of path.split('/')) {
    if (p === '' || p === '.') continue;
    if (p === '..') parts.pop();
    else parts.push(p);
  }
  return parts.slice(1).join('/');
}

function text(bytes: Uint8Array): string {
  const nul = bytes.indexOf(0);
  return Buffer.from(nul === -1 ? bytes : bytes.subarray(0, nul)).toString('utf8');
}

/** An octal number field, or the base-256 form GNU tar uses for large sizes. */
function octal(field: Uint8Array): number {
  if (((field[0] as number) & 0x80) !== 0) {
    let n = 0;
    for (let i = 1; i < field.length; i++) n = n * 256 + (field[i] as number);
    return n;
  }
  const digits = text(field).trim();
  if (digits === '') return 0;
  if (!/^[0-7]+$/.test(digits)) throw new TarError(`bad number field "${digits.slice(0, 20)}"`);
  return parseInt(digits, 8);
}

function checksumOk(header: Uint8Array): boolean {
  const stored = octal(header.subarray(148, 156));
  let unsigned = 0;
  let signed = 0;
  for (let i = 0; i < 512; i++) {
    const b = i >= 148 && i < 156 ? 32 : (header[i] as number);
    unsigned += b;
    signed += b > 127 ? b - 256 : b;
  }
  // Old tar implementations summed signed bytes.
  return stored === unsigned || stored === signed;
}

/** Pax records: `<length> <key>=<value>\n`; only `path` and `size` matter here. */
function parsePax(body: string): { path?: string; size?: number } {
  const out: { path?: string; size?: number } = {};
  for (const line of body.split('\n')) {
    const m = /^\d+ ([^=]+)=(.*)$/s.exec(line);
    if (!m) continue;
    if (m[1] === 'path') out.path = m[2] as string;
    if (m[1] === 'size' && /^\d+$/.test(m[2] as string)) out.size = Number(m[2]);
  }
  return out;
}
