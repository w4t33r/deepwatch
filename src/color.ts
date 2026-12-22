import type { Env } from './types.ts';

export interface Paint {
  red: (text: string) => string;
  yellow: (text: string) => string;
  green: (text: string) => string;
  bold: (text: string) => string;
  dim: (text: string) => string;
}

/**
 * Whether to color a stream: `FORCE_COLOR` (anything but `0` or `false`) turns it on, a
 * non-empty `NO_COLOR` turns it off, otherwise only a terminal (not a dumb one) gets color.
 */
export function useColor(env: Env, isTTY: boolean): boolean {
  const force = env['FORCE_COLOR'];
  if (force !== undefined) return force !== '0' && force !== 'false';
  if (env['NO_COLOR'] !== undefined && env['NO_COLOR'] !== '') return false;
  return isTTY && env['TERM'] !== 'dumb';
}

const sgr = (open: number, close: number) => (text: string) => `\u001b[${open}m${text}\u001b[${close}m`;
const plain = (text: string) => text;

/** ANSI colors, or functions that leave the text as it is. */
export function paint(enabled: boolean): Paint {
  return enabled
    ? { red: sgr(31, 39), yellow: sgr(33, 39), green: sgr(32, 39), bold: sgr(1, 22), dim: sgr(2, 22) }
    : { red: plain, yellow: plain, green: plain, bold: plain, dim: plain };
}
