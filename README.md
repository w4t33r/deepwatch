# deepwatch

osv-scanner tells you what is vulnerable. deepwatch tells you what to fix first, and
which package looks like it was just hijacked.

It is built to run in CI **before** `npm ci` / `pnpm install`: it reads only the
lockfile and registry metadata, and never installs or runs a dependency.

> Status: early work. Done so far: the `package-lock.json` parser, the OSV lookup
> (advisories, CVE aliases, GHSA severity, malware flag, fixed versions) and the
> KEV/EPSS data with a disk cache. No CLI yet.

## Data sources and cache

| Data | Source | Notes |
| --- | --- | --- |
| Advisories | [OSV](https://osv.dev) API | `querybatch`, then details per advisory |
| Exploited in the wild | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) JSON | falls back to the `cisagov/kev-data` mirror |
| Exploit probability | [EPSS](https://www.first.org/epss/) daily CSV | today's file and the one from 30 days earlier, for the trend |

KEV and EPSS are kept in `.deepwatch-cache/` (about 8 MB) and re-downloaded after
24 hours. A download is checked before it replaces the cache; if it fails, the old
cache is used and the report says so. In `--offline` mode nothing is downloaded and
a missing cache is an error (exit code `2`). In CI, cache the folder between runs.

## Planned

- Lockfiles: `package-lock.json` (v2/v3), `pnpm-lock.yaml`.
- Advisories from OSV / GHSA, enriched with CISA KEV and EPSS.
- Registry heuristics against the previous version: release age, a new install
  script, a tarball size jump.
- An explainable score: every finding lists its reasons.
- Output: terminal table, `report.json`, `report.csv`; SARIF after that.
- CI contract: exit code `0` pass, `1` findings above the threshold, `2` the tool
  failed. `--offline` mode with a KEV/EPSS cache.

## Development

Requires Node.js 24 or newer. Node runs the TypeScript sources directly (type
stripping), so there is no build step. Use only erasable TypeScript syntax: no
`enum`, `namespace` or constructor parameter properties.

```sh
npm ci              # install dev dependencies (install scripts are off, see .npmrc)
npm run check       # type check, then tests
npm test            # tests only
node --test test/lockfile/npm.test.ts                         # one test file
node --test --test-name-pattern="aliases" "test/**/*.test.ts" # tests matching a name
```

Tests use synthetic fixtures in `test/fixtures/` and make no network calls.

## License

MIT
