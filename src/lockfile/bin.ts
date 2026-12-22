import { clean } from '../text.ts';
import type { Signal } from '../types.ts';

/**
 * Commands a package puts into `node_modules/.bin`. That folder comes first in PATH for
 * every `npm run`, `npx` and lifecycle script, so a package that installs a command named
 * `node` or `git` runs instead of the real one, without any install script.
 */

export const BIN_POINTS = 60;

/** Commands that scripts call and expect from the system or the package manager. */
const COMMANDS: ReadonlySet<string> = new Set(
  (
    'node nodejs npm npx corepack yarn yarnpkg pnpm pnpx bun bunx deno git gh sh bash zsh dash cmd powershell pwsh ' +
    'curl wget ssh scp python python3 pip pip3 docker sudo env cat cp mv rm ls mkdir chmod echo grep sed awk find xargs tar unzip make open'
  ).split(' '),
);

/** Packages that are the command, under another name or with companions. A package named exactly like its command is one too. */
const OWNERS: Readonly<Record<string, readonly string[]>> = {
  npm: ['npx'],
  yarn: ['yarnpkg'],
  '@yarnpkg/cli-dist': ['yarn', 'yarnpkg'],
  pnpm: ['pnpx'],
  '@pnpm/exe': ['pnpm', 'pnpx'],
  bun: ['bunx'],
  corepack: ['npm', 'npx', 'yarn', 'yarnpkg', 'pnpm', 'pnpx'],
};
/** The binaries behind the `node` package. */
const NODE_BUILD = /^node-(?:bin-)?(?:linux|darwin|win|aix|sunos)-(?:x64|x86|arm64|armv7l|armv6l|ppc64|ppc64le|s390x)$/;

/** Command names from the `bin` of a package.json or lockfile entry: a map, or one path for a command named like the package. */
export function binCommands(name: string, bin: unknown): string[] {
  if (typeof bin === 'string' && bin !== '') return [name.slice(name.lastIndexOf('/') + 1)];
  if (typeof bin !== 'object' || bin === null || Array.isArray(bin)) return [];
  // npm keeps only the last part of a command's name.
  return Object.keys(bin).map((c) => c.slice(Math.max(c.lastIndexOf('/'), c.lastIndexOf('\\')) + 1));
}

/** Those of `commands` that stand in for a command `name` has no claim to. */
export function shadowedCommands(name: string, commands: readonly string[]): string[] {
  return commands.filter((c) => {
    // File names on Windows and macOS ignore case.
    const command = c.toLowerCase();
    if (!COMMANDS.has(command) || name === command || OWNERS[name]?.includes(command)) return false;
    return !(command === 'node' && NODE_BUILD.test(name));
  });
}

export function binSignal(shadowed: readonly string[]): Signal | undefined {
  if (shadowed.length === 0) return undefined;
  const names = shadowed.slice(0, 3).map((c) => `"${clean(c, 20)}"`).join(', ');
  const more = shadowed.length > 3 ? ` and ${shadowed.length - 3} more` : '';
  return {
    code: 'bin-shadows-command',
    text: `installs its own command ${names}${more}, which npm run and npx start instead of the real one`,
    points: BIN_POINTS,
  };
}
