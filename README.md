# deepwatch

osv-scanner tells you what is vulnerable. deepwatch tells you what to fix first, and
which package looks like it was just hijacked.

It is built to run in CI **before** `npm ci` / `pnpm install`: it reads only the
lockfile and registry metadata, and never installs or runs a dependency.

> Status: early work. Works today: `package-lock.json` (v2/v3), OSV advisories,
> CISA KEV, EPSS with a 30-day trend, an explainable score, table/JSON/CSV output and
> CI exit codes. Registry heuristics (hijack signals) and `pnpm-lock.yaml` are next.

## Usage

Requires Node.js 24 or newer. There is no build step and no runtime dependency.

```sh
node src/cli.ts scan                          # ./package-lock.json
node src/cli.ts scan path/to/package-lock.json --json report.json --csv report.csv
node src/cli.ts scan --fail-on 40             # fail on any score >= 40
node src/cli.ts update                        # refresh the KEV/EPSS cache
```

```
   SCORE  PACKAGE                     FIX     ADV  WHY
!    100  flatmap-stream@0.1.1 (dev)  remove    3  malware (GHSA-9x64-5r7x-2q53) +100
!    100  ua-parser-js@0.7.29         0.7.30    1  malware (GHSA-pjwm-rvh2-c87w) +100
      21  lodash@4.17.20              4.18.0    4  EPSS 0.21 (top 2.4%) +6; HIGH +15
      21  minimist@1.2.5              1.2.6     1  EPSS 0.05 (top 7.9%) +1; CRITICAL +20

5 package(s) checked, 1 not checked, 4 with advisories, 2 at --fail-on kev: FAIL
```

Rows marked `!` meet `--fail-on`. `FIX` is one version that closes every advisory
of the package; `remove` means malware with no clean version. Packages from git,
local files or plain URLs are not checked (an advisory for a registry name does not
apply to them) and are listed in a warning.

| Option | Meaning |
| --- | --- |
| `--fail-on <policy>` | `none`, `malware`, `kev` (default: KEV or malware) or a score `1`-`100` |
| `--json <file>` | full report; `-` prints it to stdout |
| `--csv <file>` | one row per vulnerable package |
| `--offline` | KEV and EPSS from the cache only; OSV is still queried |
| `--cache-dir <dir>` | KEV/EPSS cache, default `.deepwatch-cache` |
| `--osv-url <url>` | OSV API base, default `https://api.osv.dev` |

Exit codes: `0` pass, `1` at least one finding meets `--fail-on`, `2` error (bad
input, a service down, bad arguments): no verdict, never a silent pass.

## Score

Each advisory gets 0-100 points; a package takes its highest advisory. Every point
is listed in the `WHY` column and in the JSON report.

| Signal | Points |
| --- | --- |
| Malware (`MAL-` advisory or CWE-506) | 100, nothing else counts |
| In CISA KEV | +50 |
| KEV: used in ransomware campaigns | +10 |
| EPSS score | EPSS x 30 (0-30) |
| EPSS rose by 0.05 or more in 30 days | +5 |
| GHSA severity | CRITICAL +20, HIGH +15, MODERATE +8, LOW +3 |
| Dev-only package (not malware, not KEV) | minus half |

Missing data is shown as "no data" and adds nothing; it is never read as "low risk".
Malware in a dev dependency keeps 100: `npm ci` installs dev dependencies in CI and
runs their install scripts there. A KEV vulnerability in a dev dependency keeps all
its points too: it is exploited in the wild, and dev tools run on developer machines
and CI runners. A remote code execution in a dev server, for example, is a dev-time risk.

## In CI

Run deepwatch before installing dependencies, and keep the KEV/EPSS cache between runs:

```sh
node deepwatch/src/cli.ts update                 # once a day, or when the cache is empty
node deepwatch/src/cli.ts scan package-lock.json --offline --json report.json
npm ci                                           # only runs if the scan passed
```

With `--offline` a scan never waits on cisa.gov or the EPSS host; a missing cache
fails the step with exit code `2` instead of passing it unchecked.

## Data sources and cache

| Data | Source | Notes |
| --- | --- | --- |
| Advisories | [OSV](https://osv.dev) API | `querybatch`, then details per advisory |
| Exploited in the wild | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) JSON | falls back to the `cisagov/kev-data` mirror |
| Exploit probability | [EPSS](https://www.first.org/epss/) daily CSV | today's file and the one from 30 days earlier, for the trend |

KEV and EPSS are kept in `.deepwatch-cache/` (about 8 MB) and re-downloaded after
24 hours. A download is checked before it replaces the cache; if it fails, the old
cache is used and the report says so. KEV/EPSS are loaded only when an advisory has
a CVE, so a clean lockfile needs no cache at all.

## Planned

- Registry heuristics against the previous version: release age, a new install
  script, a tarball size jump.
- `pnpm-lock.yaml`.
- SARIF output.

## Development

Node runs the TypeScript sources directly (type stripping). Use only erasable
TypeScript syntax: no `enum`, `namespace` or constructor parameter properties.

```sh
npm ci              # install dev dependencies (install scripts are off, see .npmrc)
npm run check       # type check, then tests
npm test            # tests only
node --test test/lockfile/npm.test.ts                         # one test file
node --test --test-name-pattern="aliases" "test/**/*.test.ts" # tests matching a name
```

Tests use synthetic or recorded fixtures in `test/fixtures/` and make no network calls.

## License

MIT
