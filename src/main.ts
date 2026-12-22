import { existsSync } from 'node:fs';
import { appendFile, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';

import { loadAllowlist } from './allowlist.ts';
import { defaultCacheDir, OLD_CACHE_DIR } from './cache-dir.ts';
import { InputError, ServiceError } from './errors.ts';
import type { HttpOptions } from './http.ts';
import { loadIntel } from './intel/cache.ts';
import { findLockfile } from './lockfile/index.ts';
import { paint } from './color.ts';
import { annotations, stepSummary } from './github.ts';
import { inspect, inspectSummary, renderInspection } from './inspect.ts';
import { renderCsv, summaryLine } from './report.ts';
import { toSarif } from './sarif.ts';
import { scan, type Report } from './scan.ts';
import { parseFailOn } from './score.ts';
import { renderReport, type Style } from './terminal.ts';
import { clean } from './text.ts';
import type { Env } from './types.ts';
import { VERSION } from './version.ts';

/** Exit codes: the CI contract. */
export const EXIT = { pass: 0, fail: 1, error: 2 } as const;

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  /** Whether each stream gets ANSI colors (see useColor). Default: neither. */
  color?: { stdout: boolean; stderr: boolean };
  /** Columns of the terminal stdout is; undefined when it is not one. */
  width?: number;
  /** Shows what is going on until the next call; undefined clears it. Only on a terminal. */
  progress?: (text: string | undefined) => void;
}

/** Overrides for tests: network stand-ins and fixed time. */
export interface Deps {
  http?: HttpOptions;
  kevUrls?: string[];
  epssBaseUrl?: string;
  now?: () => Date;
  /** Stands in for process.env. */
  env?: Env;
}

export const USAGE = `Usage:
  deepwatch scan [lockfile] [options]   check a lockfile (default: the one in the current folder)
  deepwatch inspect <name@version> [options]
                                        look into one package: its registry history,
                                        advisories and hijack score
  deepwatch update [--cache-dir <dir>]  download KEV and EPSS into the cache
  deepwatch --version                   print the version

Options for scan:
  --fail-on <policy>   exit 1 when a finding meets it:
                         malware   malware only
                         kev       malware or a KEV vulnerability
                         suspect   kev, or hijack signals worth 50+ points (default)
                         cvss:7    suspect, or a vulnerability with CVSS 7 or more
                         epss:0.1  suspect, or one with an EPSS probability of 10%
                                   or more
                         none      never
  --cooldown <hours>   a release younger than this counts as fresh. Default: 72
  --registry <url>     a registry lockfile URLs may point to, besides npmjs and
                       the .npmrc next to the lockfile (repeatable)
  --allowlist <file>   accepted risk: findings listed there with a reason and a last
                       day do not fail the scan (malware always does)
  --verbose            list every finding, with its advisories and signals
  --json <file>        write the full report as JSON; "-" prints it to stdout
  --csv <file>         write one row per flagged package as CSV
  --sarif <file>       write the findings as SARIF, for GitHub code scanning
  --offline            take KEV and EPSS from the cache only (OSV and the
                       registry are still queried)
  --no-content         do not download the tarballs of suspicious versions to
                       compare their contents (they are never run either way)
  --cache-dir <dir>    cache folder (KEV, EPSS, registry). Default: deepwatch in the
                       cache folder of the user, such as ~/.cache/deepwatch
  --no-github          in GitHub Actions, no annotations and no step summary
                       (they are on there; --github turns them on elsewhere)
  --osv-url <url>      OSV API base URL. Default: https://api.osv.dev

Options for inspect: --fail-on, --cooldown, --allowlist, --json, --offline,
--no-content, --cache-dir and --osv-url as for scan, and:
  --lockfile <file>    also show the package's entries in this lockfile, checked
                       for tampering
  --registry <url>     the registry to ask. Default: https://registry.npmjs.org

Exit codes: 0 pass, 1 findings at --fail-on, 2 error (no verdict).
`;

export async function main(argv: readonly string[], io: Io, deps: Deps = {}): Promise<number> {
  const [command, ...rest] = argv;
  try {
    switch (command) {
      case 'scan':
        return await runScan(rest, io, deps);
      case 'update':
        return await runUpdate(rest, io, deps);
      case 'inspect':
        return await runInspect(rest, io, deps);
      case 'version':
      case '--version':
      case '-v':
        io.stdout(`${VERSION}\n`);
        return EXIT.pass;
      case undefined:
      case 'help':
      case '--help':
      case '-h':
        io.stdout(USAGE);
        return command === undefined ? EXIT.error : EXIT.pass;
      default:
        io.stderr(`deepwatch: unknown command "${command}"\n\n${USAGE}`);
        return EXIT.error;
    }
  } catch (err) {
    if (isUsageError(err)) {
      io.stderr(`deepwatch: ${(err as Error).message}\n\n${USAGE}`);
    } else if (err instanceof InputError || err instanceof ServiceError) {
      // Messages can quote the lockfile or a service: print them safely.
      io.stderr(`deepwatch: ${clean(err.message)}\n`);
    } else {
      io.stderr(`deepwatch: unexpected error: ${(err as Error).stack ?? String(err)}\n`);
    }
    return EXIT.error;
  }
}

async function runScan(args: readonly string[], io: Io, deps: Deps): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    allowPositionals: true,
    allowNegative: true,
    options: {
      github: { type: 'boolean' },
      verbose: { type: 'boolean', default: false },
      'fail-on': { type: 'string', default: 'suspect' },
      cooldown: { type: 'string', default: '72' },
      registry: { type: 'string', multiple: true },
      json: { type: 'string' },
      csv: { type: 'string' },
      sarif: { type: 'string' },
      offline: { type: 'boolean', default: false },
      content: { type: 'boolean', default: true },
      'cache-dir': { type: 'string' },
      'osv-url': { type: 'string' },
      allowlist: { type: 'string' },
    },
  });
  if (positionals.length > 1) throw new InputError('scan takes one lockfile');
  const cooldownHours = parseCooldown(values.cooldown);

  const { progress } = io;
  const report = await scan({
    lockfile: positionals[0] ?? (await findLockfile(process.cwd())),
    ...(progress && { onProgress: progress }),
    failOn: parseFailOn(values['fail-on']),
    cooldownHours,
    registries: values.registry ?? [],
    env: deps.env ?? process.env,
    cacheDir: cacheDirOf(values['cache-dir'], io, deps),
    offline: values.offline,
    content: values.content,
    ...(values['osv-url'] && { osvUrl: values['osv-url'] }),
    ...(values.allowlist !== undefined && { allowlist: await loadAllowlist(values.allowlist) }),
    ...(deps.kevUrls && { kevUrls: deps.kevUrls }),
    ...(deps.epssBaseUrl && { epssBaseUrl: deps.epssBaseUrl }),
    ...(deps.http && { http: deps.http }),
    ...(deps.now && { now: deps.now }),
  }).finally(() => progress?.(undefined));

  const warn = paint(io.color?.stderr ?? false).yellow('warning:');
  for (const w of report.warnings) io.stderr(`${warn} ${clean(w)}\n`);
  const json = `${JSON.stringify(report, null, 2)}\n`;
  if (values.json === '-') {
    io.stdout(json);
    io.stderr(`${summaryLine(report, io.color?.stderr ?? false)}\n`);
  } else {
    io.stdout(renderReport(report, { ...styleOf(io), verbose: values.verbose }));
    if (values.json) await writeOutput(values.json, json);
  }
  if (values.csv) await writeOutput(values.csv, renderCsv(report));
  const env = deps.env ?? process.env;
  if (values.sarif) {
    const { sarif, leftOut } = toSarif(report, env['GITHUB_WORKSPACE'] ?? process.cwd(), process.cwd());
    await writeOutput(values.sarif, `${JSON.stringify(sarif, null, 2)}\n`);
    if (leftOut > 0) io.stderr(`${warn} ${leftOut} finding(s) did not fit in the SARIF file: see the JSON report\n`);
  }
  if (values.github ?? env['GITHUB_ACTIONS'] === 'true') await reportToGithub(report, io, env);
  return report.failed ? EXIT.fail : EXIT.pass;
}

/**
 * Annotations go to stderr (the runner reads workflow commands from both streams, and
 * stdout may hold the JSON report); the summary is appended to $GITHUB_STEP_SUMMARY. A
 * summary that cannot be written is a warning: it changes neither verdict nor exit code.
 */
async function reportToGithub(report: Report, io: Io, env: Env): Promise<void> {
  const cwd = process.cwd();
  const { lines, leftOut } = annotations(report, env['GITHUB_WORKSPACE'] ?? cwd, cwd);
  for (const line of lines) io.stderr(`${line}\n`);
  const file = env['GITHUB_STEP_SUMMARY'];
  if (!file) return;
  try {
    await appendFile(file, stepSummary(report, leftOut));
  } catch (err) {
    io.stderr(`warning: cannot write the GitHub step summary: ${clean((err as Error).message)}\n`);
  }
}

async function runInspect(args: readonly string[], io: Io, deps: Deps): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    allowPositionals: true,
    allowNegative: true,
    options: {
      'fail-on': { type: 'string', default: 'suspect' },
      cooldown: { type: 'string', default: '72' },
      registry: { type: 'string' },
      lockfile: { type: 'string' },
      json: { type: 'string' },
      offline: { type: 'boolean', default: false },
      content: { type: 'boolean', default: true },
      'cache-dir': { type: 'string' },
      'osv-url': { type: 'string' },
      allowlist: { type: 'string' },
    },
  });
  if (positionals.length !== 1) {
    throw new InputError('inspect takes one package as name@version, e.g. lodash@4.17.21');
  }
  io.progress?.(`Looking up ${positionals[0] as string}`);
  const result = await inspect({
    spec: positionals[0] as string,
    failOn: parseFailOn(values['fail-on']),
    cooldownHours: parseCooldown(values.cooldown),
    cacheDir: cacheDirOf(values['cache-dir'], io, deps),
    offline: values.offline,
    content: values.content,
    env: deps.env ?? process.env,
    ...(values.registry && { registry: values.registry }),
    ...(values.lockfile && { lockfile: values.lockfile }),
    ...(values['osv-url'] && { osvUrl: values['osv-url'] }),
    ...(values.allowlist !== undefined && { allowlist: await loadAllowlist(values.allowlist) }),
    ...(deps.kevUrls && { kevUrls: deps.kevUrls }),
    ...(deps.epssBaseUrl && { epssBaseUrl: deps.epssBaseUrl }),
    ...(deps.http && { http: deps.http }),
    ...(deps.now && { now: deps.now }),
  }).finally(() => io.progress?.(undefined));
  const warn = paint(io.color?.stderr ?? false).yellow('warning:');
  for (const w of result.warnings) io.stderr(`${warn} ${clean(w)}\n`);
  const json = `${JSON.stringify(result, null, 2)}\n`;
  if (values.json === '-') {
    io.stdout(json);
    io.stderr(`${inspectSummary(result, io.color?.stderr ?? false)}\n`);
  } else {
    io.stdout(renderInspection(result, styleOf(io)));
    if (values.json) await writeOutput(values.json, json);
  }
  return result.failed ? EXIT.fail : EXIT.pass;
}

/** `--cache-dir`, or the user's cache folder: with a word about a cache left where it used to be. */
function cacheDirOf(option: string | undefined, io: Io, deps: Deps): string {
  if (option !== undefined) return option;
  const dir = defaultCacheDir(deps.env ?? process.env);
  if (existsSync(OLD_CACHE_DIR)) {
    const warn = paint(io.color?.stderr ?? false).yellow('warning:');
    io.stderr(
      `${warn} ${OLD_CACHE_DIR} in this folder is no longer used: the cache is now ${dir}. ` +
        `Delete the old one, cache the new folder in CI, or pass --cache-dir\n`,
    );
  }
  return dir;
}

function styleOf(io: Io): Style {
  return { color: io.color?.stdout ?? false, ...(io.width !== undefined && { width: io.width }) };
}

function parseCooldown(value: string): number {
  const hours = Number(value);
  if (!/^\d+$/.test(value) || hours < 1 || hours > 24 * 30) {
    throw new InputError(`--cooldown must be whole hours from 1 to 720, got "${value}"`);
  }
  return hours;
}

async function runUpdate(args: readonly string[], io: Io, deps: Deps): Promise<number> {
  const { values } = parseArgs({
    args: [...args],
    options: { 'cache-dir': { type: 'string' } },
  });
  const cacheDir = cacheDirOf(values['cache-dir'], io, deps);
  const intel = await loadIntel(new Set(), {
    cacheDir,
    force: true,
    ...(deps.kevUrls && { kevUrls: deps.kevUrls }),
    ...(deps.epssBaseUrl && { epssBaseUrl: deps.epssBaseUrl }),
    ...(deps.http && { http: deps.http }),
    ...(deps.now && { now: deps.now }),
  });
  for (const w of intel.warnings) io.stderr(`warning: ${w}\n`);
  if (!intel.downloaded.kev || !intel.downloaded.epss) {
    io.stderr('deepwatch: update failed: the cache was not refreshed\n');
    return EXIT.error;
  }
  const past = intel.epssPast ? `, trend from ${intel.epssPast.scoreDate}` : ', no trend data';
  io.stdout(
    `KEV ${intel.kev.version} (${intel.kev.entries.size} CVEs), ` +
      `EPSS ${intel.epss.scoreDate} (${intel.epss.rows} CVEs${past}) -> ${cacheDir}\n`,
  );
  return EXIT.pass;
}

async function writeOutput(path: string, text: string): Promise<void> {
  try {
    await writeFile(path, text);
  } catch (err) {
    throw new InputError(`cannot write ${path}: ${(err as Error).message}`);
  }
}

function isUsageError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' && code.startsWith('ERR_PARSE_ARGS');
}
