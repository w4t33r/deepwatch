import { gzipSync } from 'node:zlib';

/**
 * Build an npm-style package tarball in memory: ustar entries under `package/`, gzipped.
 * Names longer than 100 bytes get a pax header, or a GNU `L` entry with `longNames: 'gnu'`.
 */
export function tgz(
  files: Record<string, string | Uint8Array>,
  opts: { prefix?: string; longNames?: 'pax' | 'gnu' } = {},
): Uint8Array {
  return gzipSync(tar(files, opts));
}

export function tar(
  files: Record<string, string | Uint8Array>,
  opts: { prefix?: string; longNames?: 'pax' | 'gnu' } = {},
): Buffer {
  const blocks: Buffer[] = [];
  for (const [path, content] of Object.entries(files)) {
    const name = `${opts.prefix ?? 'package/'}${path}`;
    const data = typeof content === 'string' ? Buffer.from(content) : Buffer.from(content);
    if (Buffer.byteLength(name) > 100) {
      if (opts.longNames === 'gnu') {
        blocks.push(...entry('././@LongLink', Buffer.from(`${name}\0`), 'L'));
      } else {
        const record = (body: string) => {
          let len = body.length + 3;
          while (`${len} ${body}\n`.length !== len) len = `${len} ${body}\n`.length;
          return `${len} ${body}\n`;
        };
        blocks.push(...entry('PaxHeader', Buffer.from(record(`path=${name}`)), 'x'));
      }
    }
    blocks.push(...entry(name.slice(0, 100), data, '0'));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

export function header(name: string, size: number, type: string): Buffer {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100, 'utf8');
  h.write('0000644\0', 100);
  h.write('0000000\0', 108);
  h.write('0000000\0', 116);
  h.write(`${size.toString(8).padStart(11, '0')}\0`, 124);
  h.write('00000000000\0', 136);
  h.write('        ', 148);
  h.write(type, 156);
  h.write('ustar\0', 257);
  h.write('00', 263);
  let sum = 0;
  for (const b of h) sum += b;
  h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
  return h;
}

function entry(name: string, data: Buffer, type: string): Buffer[] {
  const pad = Buffer.alloc((512 - (data.length % 512)) % 512);
  return [header(name, data.length, type), data, pad];
}
