# deepwatch

osv-scanner tells you what is vulnerable. deepwatch tells you what to fix first, and
which package looks like it was just hijacked.

It is built to run in CI **before** `npm ci` / `pnpm install`: it reads only the
lockfile and registry metadata, and never installs or runs a dependency.

> Status: early work. Done so far: the `package-lock.json` parser and the OSV lookup
> (advisories, CVE aliases, GHSA severity, malware flag, fixed versions). No CLI yet.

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
