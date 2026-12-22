# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

deepwatch (npm package `deepwatch-cli`, command `deepwatch`) scans a lockfile **before** install. It reads the lockfile and registry metadata, and never installs or runs a dependency; only for suspicious versions does it download tarballs to read their contents in memory. It ranks advisories (OSV, CISA KEV, EPSS) and registry hijack signals into an explainable 0-100 score, then exits 0 (pass), 1 (a finding meets `--fail-on`) or 2 (error, no verdict). `README.md` is the user-facing spec for options, scoring tables and lockfile support.

Three commands: `scan [lockfile]`, `inspect <name@version>` (one version's registry history with no age limits, scored and exited like a scan) and `update` (refresh the KEV/EPSS cache).

## Commands

Requires Node 24+. On an older Node, `npm test` fails with `Could not find 'test/**/*.test.ts'`. Switch in the same command, since shell state does not carry over between commands: `nvm use 24 >/dev/null && npm run check`.

```sh
npm ci                     # dev deps only (typescript, @types/node); .npmrc turns install scripts off and saves exact versions
node src/cli.ts scan       # run from source: Node strips the types, no build step
npm run check              # tsc type check, then all tests
npm test                   # tests only (node:test)
node --test test/lockfile/npm.test.ts                          # one file
node --test --test-name-pattern="aliases" "test/**/*.test.ts"  # tests matching a name
npm run build              # tsc -p tsconfig.build.json: src/ -> dist/
npm run check-pack         # after build: the npm pack contents match the allowlist in scripts/check-pack.js
```

CI (`.github/workflows/ci.yml`) runs, in order: a check that `CHANGELOG.md` has a `## [X.Y.Z]` section for the `package.json` version, `node src/cli.ts scan package-lock.json` (deepwatch scans its own lockfile before `npm ci`, so a new dev dependency must pass that scan), `npm ci`, `check`, `build`, `check-pack`, `node dist/cli.js --version`.

## TypeScript constraints

- Source runs directly under Node type stripping, so use **erasable syntax only**: no `enum`, `namespace`, or constructor parameter properties (`erasableSyntaxOnly` enforces this).
- Relative imports use the `.ts` extension (`./scan.ts`). The build rewrites them to `.js` (`rewriteRelativeImportExtensions`).
- `verbatimModuleSyntax`: type-only imports must use `import type` / `type X`.
- `noUncheckedIndexedAccess` is on. The code narrows indexed values with `as T` where the bound is already known.
- **No runtime dependencies.** Everything uses Node built-ins (`fetch`, `node:test`, `parseArgs`, `zlib`), plus in-house semver (`src/semver.ts`) and a YAML subset parser (`src/lockfile/yaml.ts`).
- `src/version.ts` reads `../package.json` relative to its own file, so it works from both `src/` and `dist/`. Keep modules that need it one level below the root.

## Architecture

Pipeline: `cli.ts` → `main.ts` → `scan.ts` → `terminal.ts` (text) and `report.ts` (CSV, one-line summary)

- **`main.ts`** parses arguments with `node:util` `parseArgs`, maps errors to exit codes, and writes JSON/CSV. It takes an `Io` (stdout/stderr) and `Deps` (fake `fetch`, KEV/EPSS URLs, fixed `now`, `env`), which is how tests drive the whole CLI offline. stdout holds only the text report, or the JSON with `--json -`; warnings, the summary line and GitHub annotations go to stderr, so `--json -` stays valid JSON.
- **`scan.ts`** orchestrates:
  1. parse the lockfile into unique `LockedPackage`s (`types.ts`);
  2. check the lockfile itself, offline (`lockfile/tamper.ts`), which decides the URLs never to request;
  3. split out registry packages (git/file/remote ones are only listed in a warning);
  4. run `queryOsv`, `checkRegistry` and `checkConfusion` in parallel;
  5. derive hijack signals (`registry/signals.ts`), then typosquats;
  6. read the tarballs of suspicious versions (`content/check.ts`), chosen by the registry signals from step 5;
  7. load KEV/EPSS **only if some advisory has a CVE**;
  8. `buildFindings` (`score.ts`), then add `introducedBy`, `previous` and the lockfile line to each finding.

  Every check adds to one `signals` map keyed by `name@version`; `buildFindings` only sums it.

  `Report` (`scan.ts`) and `Inspection` (`inspect.ts`) are the JSON outputs of `scan` and `inspect`: public contracts.
- **`lockfile/`**: `index.ts` picks a parser by file name and content, and `findLockfile` auto-detects the lockfile (two package managers' lockfiles in one folder is an error). Each parser feeds entries into `PackageCollector` (`collect.ts`), which merges copies of one `name@version`: a single prod copy makes it prod, and any install script marks it. npm and pnpm v6 lockfiles carry dev/optional flags. pnpm v9 and Bun do not, so `graph.ts` `classify` derives the flags by walking from the roots. Yarn records neither (all packages count as prod, with a warning). `spec.ts` handles `name@spec` splitting, npm aliases (`npm:real@ver`) and git specs. Every parser also sets `LockfileData.graph` (edges between `Entry.path`s, plus roots; Yarn 1 has no roots and gives `bySpec` so `scan` adds package.json's), and `introduced.ts` walks it for `Finding.introducedBy` and, for failing findings, the shortest chain (`introducedPath`, drawn by `diagram` in `github.ts`), which `actions.ts` turns into `via` and the upgrade advice.
- **`lockfile/tamper.ts`** checks the lockfile itself, offline, before anything is fetched. It looks at `entries` (every copy, not the merged packages, so a tampered copy can't hide behind a clean one) and flags URLs that don't name the package on a configured registry, foreign hosts, plain URLs, git repositories (`repoKey` in `spec.ts` compares them) and local tarballs the project didn't ask for, another package in place of a direct dependency (`LockfileData.direct`), `http://` and missing integrity. Parsers return a `LockfileData` (`collect.ts`) whose `specs` hold **only the project's own** dependency specs (lockfile root/workspaces, the `specifier` of pnpm importers but never their `version`, Bun `workspaces`, Yarn 2+ workspace entries, overrides) plus the `package.json` next to the lockfile and those of its `workspaces`. Specs that a dependency's entry claims are only written in the lockfile, so an attacker could add them: never trust them. Allowed registries come from npmjs/yarnpkg, `.npmrc` (next to the lockfile and `$npm_config_userconfig`), `$npm_config_registry` and `--registry`. `scan.ts` never requests a URL that has a URL signal (`isUrlSignal`).
- **`lockfile/bin.ts`** knows the commands a package must not install (`bin-shadows-command`). `scan.ts` applies it to `Entry.bin` for any age; `signals.ts` covers recent versions for formats that record no commands, and `inspect.ts` asks the registry document. Before adding a command, check it against real lockfiles: `tsc`, `jest` and `esbuild` have several honest owners.
- **`lockfile/yaml.ts`** is deliberately strict. Anchors, aliases, tags, tabs and duplicate keys throw `InputError` rather than risk a package going unread. Keep it strict when extending it.
- **`advisories/osv.ts`**: `querybatch` (ids only, paginated per query), then `GET /v1/vulns/{id}` per unique id. Malware means a `MAL-` id or CWE-506.
- **`registry/registry.ts`**: a tiered cost model, so most packages cost one tarball `HEAD`:
  - an abbreviated packument only for uploads within 30 days;
  - a full packument only within the cooldown.

  Recent uploads also get dependency names (for `new-dependency`) and, when both versions have provenance, their attestations (repository, workflow, ref and event, for `provenance-source-changed`). Recent versions with an install script get their manifest, whose hook commands `scripts.ts` matches for `risky-install-script`. Uploads within the cooldown get the full packument, where `_npmUser` is compared in memory for `new-publisher` and `trusted-publisher-dropped`; only the booleans are stored. Its `time` gives `publish-burst` (`nearbyVersions`, shared with `inspect`), `dormant-revived` and `new-package`, so `asScanned` must drop those outside the cooldown too. Within the cooldown, `facts.previous` is the last version published at least a cooldown earlier (`settledTimes`), not the one right before, which may be part of the same takeover (`facts.skipped`); decide this by the version's age, never by `deep`, or `inspect` and `scan` diverge.

  Results are cached in `<cache-dir>/registry.json`, keyed by tarball URL. The verdict must not depend on the cache: versions within the cooldown are neither read from nor written to it, cached facts go through `asScanned`, and an entry older than a day is re-checked with a `HEAD` (npm may have removed the version). Only the listed fields are kept: never store maintainer or publisher names or e-mails. If the lockfile names no registry (pnpm, Yarn 2+, Bun) and npmjs has no such package at all, that is a warning (likely a private package), not a removal.
- **`registry/confusion.ts`**: dependency confusion for packages recorded on a non-npmjs registry (trusted URLs only). A `HEAD` of the same version on npmjs means a mirror (cached in `confusion.json`) unless the scope is in `RegistryConfig.privateScopes` (from `@scope:registry` in `.npmrc`); otherwise the npmjs packument decides between `public-name-clash` and an "unclaimed name" warning.
- **`registry/typosquat.ts`**: offline check of `LockfileData.directNames` (collected by `PackageCollector.specsOf`/`direct`), the `package.json` names (`manifestDeps`) and newly added dependency names against `popular.ts`. `popular.ts` is generated: change `scripts/gen-popular.js` and run `npm run gen:popular` (from the `npm-high-impact` dev dependency), never edit it by hand. Re-measure false positives (high-impact names outside the list) when changing a rule.
- **`content/`**: the content check. `check.ts` picks versions (`wantsContentCheck`: uploaded within 30 days, with a registry signal or an install script; at most 20, most suspicious first), downloads each tarball and the previous version's with `fetchBytes(..., maxBytes)`, checks the lockfile integrity, and caches verdicts in `<cache-dir>/content.json` (the signals only, points included). `tar.ts` reads tar.gz in memory with size and entry limits; never extract to disk or run anything. `install-code.ts` follows what the install hooks run through the package's files (`installCode`) and lists what it could not read (`unread`, a warning); `gyp.ts` scans `binding.gyp` (a Python literal, never evaluated) for the commands a build runs, which are followed like hooks, and for payloads (`risky-build-file`); file text is attacker-controlled, so keep its regular expressions linear. `analyze.ts` compares the capabilities of that install-time code (network, exec, secrets, decode-eval, editor-hook, self-delete, obfuscated: obfuscator names, code behind a wide gap, invisible characters) with the previous version, so long-standing installers are not flagged. `runtime.ts` does the same for code that runs on import, with narrower rules: a kind counts only if no `.js` file of the previous version had it (`runtime-capability-added`, `disguised-file`). Measure false positives on latest/previous pairs of popular packages when changing one. Download failures are warnings, never a silent pass. `inspect` applies the same rule as `scan`.
- **`intel/`**: `cache.ts` downloads the KEV JSON (CISA, then a GitHub mirror) and EPSS daily CSVs (current and about 30 days back, for the trend). Downloads are validated, then written via a temp file and rename, with a 24 h TTL. A failed download falls back to the cache with a warning. `--offline` reads only the cache, and a missing cache is an error. `deepwatch update` is `loadIntel` with `force: true`; it exits 2 unless both KEV and EPSS downloaded.
- **`score.ts`** holds advisory points, the dev discount (not applied to malware or KEV), `--fail-on` policies and `SUSPECT_THRESHOLD`. Signal points live next to their checks: `SIGNAL_POINTS` (`registry/signals.ts`), `LOCKFILE_POINTS` (`lockfile/tamper.ts`), `CONTENT_POINTS` (`content/analyze.ts`), `CONFUSION_POINTS` (`registry/confusion.ts`) and `TYPOSQUAT_POINTS` (`registry/typosquat.ts`). All of them add up to `hijackScore` (capped at 100), which `--fail-on suspect` compares with `SUSPECT_THRESHOLD`. Every point must carry a `Reason` text, because `--verbose` and the JSON list each one.
- **`allowlist.ts`**: `--allowlist`, read only when passed (never auto-detected: the scanned repository must not allow itself). `applyAllowlist` runs after `buildFindings`, in `scan` and `inspect`, and records `Finding.allowed`; `remaining()` (`score.ts`) is the finding without it, which the verdict and `actions.ts` use, while `score` keeps counting everything. Malware and `removed` cannot be allowed, and a signal with a `url` only together with that URL.
- **`actions.ts`** turns failing findings into `Action`s (kind, evidence, steps), most serious first: malware, then tampered lockfile, likely hijack, KEV, plain advisory. `terminal.ts` renders them grouped by kind, and other outputs should reuse `planActions` instead of writing their own advice. Suggested commands go through `shellQuote`. A URL that isn't `SAFE_URL` is left out of a command entirely.
- **`terminal.ts`**: the text of `scan`, most important part last (a terminal shows the end): checks, what does not block, what blocks, verdict. `Action.commands` holds the commands that steps end with, so that they get an unbroken line; never find a command in a step by its text, which can contain a package name. Rows that are cut are counted, and allowed findings are never cut. `Io.progress` (set by `cli.ts` only when stderr is a terminal) shows `ScanOptions.onProgress`; `main.ts` clears it before printing anything.
- **`color.ts`**: `useColor(env, isTTY)` decides per stream (`FORCE_COLOR` wins, then `NO_COLOR`, then TTY), and `cli.ts` passes the result in `Io.color`. Renderers pad first and color after, so widths stay right. Tests run without color.
- **`inspect.ts`**: `deepwatch inspect`. It calls `registry.ts` `lookup()` with `deep: true` (no age windows, scripts and provenance of both versions, raw documents returned, and for a removed version the packument timeline), but scores through `asScanned()`, and runs every check that `scan` does, so the verdicts match (`test/inspect.test.ts` compares the two): a new check goes into both. The typosquat check takes the name for a direct dependency, unless `--lockfile` says it is not. It never fetches a URL from `--lockfile`.
- **`github.ts`**: workflow-command annotations (to stderr; `escapeData`/`escapeProperty` keep outside text on one command line) and the Markdown step summary (`md()` backslash-escapes prose, `code()` fences values, `mermaid()` encodes labels of the diagram). Both reuse `actionFor`/`planActions`. `lockfile/locate.ts` finds the lockfile line of a finding (the URL line for a tampered entry), best effort.
- **`sarif.ts`**: `--sarif`, one result per advisory or signal. Every `SignalCode` needs an entry in `RULES` (the type enforces it). The fingerprint holds version and URL, so a dismissed alert does not hide the next problem; changing it reopens every alert. Allowed parts are left out, because GitHub ignores `suppressions`.
- **`http.ts`** is the only network layer: `fetchJson` / `fetchBytes` / `fetchHead`, with a timeout, retries on network errors (a body cut off midway included), 429 and 5xx (honouring `Retry-After` up to 30 s), and failures turned into `ServiceError`. A body that was read but refused (not JSON, too large) is not retried. Use `pool.ts` `mapLimit` for bounded concurrency.

## Invariants to preserve

- **Caches hold verdicts, not only raw data, and are not refreshed** (except KEV/EPSS): the daily `HEAD` for `registry.json` only checks that the version is still there. `registry.json`, `content.json` and `confusion.json` each have their own `CACHE_VERSION`. Bump it when the shape changes *or* when a rule behind a cached result does: the patterns in `registry/scripts.ts` (`registry.json`), or the rules and points in `content/` (`content.json`). Otherwise versions already scanned keep the old result.
- **Never a silent pass.** Bad input throws `InputError` and service failures throw `ServiceError` (`errors.ts`). Both become exit 2. Non-fatal problems go into the report's `warnings`.
- **Missing data is "no data"**, never treated as low risk (for example, a CVE without an EPSS score adds nothing and says so).
- Text from outside (lockfile, registry, OSV) goes through `clean()` (`src/text.ts`) before it is printed: it strips control, zero-width and bidi characters. Treat the lockfile as possibly hostile too.
- Each `Signal` carries a stable `code` (`SignalCode` in `types.ts`). The report and tools key off it, so don't rename codes. The `lockfile-` prefix has meaning: it decides the summary counts (`scan.ts`) and the action kind (`actions.ts`). A new code also goes into `URL_CODES` (`lockfile/tamper.ts`) if it is about a URL that must not be fetched, or `CONTENT_CODES` (`inspect.ts`) if it comes from the content check.
- When changing points, policies, options or the report shape, update the matching tables in `README.md` (Options, Score, Hijack signals, Package contents, Lockfile checks, Typosquatting, Dependency confusion) and `USAGE` in `main.ts`, and add an entry under `[Unreleased]` in `CHANGELOG.md`. Before 1.0, only a minor version may change the score, the report format or `--fail-on` policies; a patch version must not.

- The default cache folder is the user's (`cache-dir.ts`), never the scanned repository: cached verdicts are trusted, so a cache committed in a pull request would hide findings.

## Tests

`node:test` with `node:assert/strict`. No test touches the network. HTTP goes through `test/helpers/fake-fetch.ts` (`fakeFetch(handler)` records `calls`), passed via `HttpOptions.fetch` or `Deps.http`. Use `attempts: 1, backoffMs: 0` to avoid retry delays. OSV responses are recorded in `test/fixtures/osv/`, and lockfile samples for every format are in `test/fixtures/lockfiles/`. `test/main.test.ts` shows the full offline CLI harness: a fixed `now`, and a temp `--cache-dir` per run.

Always pass `env` (`Deps.env`, `ScanOptions.env`, `InspectOptions.env`), as `test/main.test.ts` does. Without it the code falls back to `process.env`, so the developer's `npm_config_userconfig` (`~/.npmrc` registries) or CI's `GITHUB_ACTIONS` changes the result. Code that needs an environment variable takes an `Env` (`types.ts`) and never reads `process.env` itself.

## Releases and conventions

- Commits follow Conventional Commits (`feat:`, `fix:`, `docs:`, `ci:`, `build:`, `chore:`). Changes reach `main` through pull requests.
- To release: in a pull request, run `npm version X.Y.Z --no-git-tag-version` and turn `[Unreleased]` into `[X.Y.Z] - <date>` in `CHANGELOG.md` (CI fails without that section). Merging it is the release: `release.yml` runs on every push to main, and when the `package.json` version is not on npm it runs the checks, publishes with npm trusted publishing (OIDC, no token), then tags `vX.Y.Z` and creates a GitHub release from the CHANGELOG section. Don't push tags by hand, and keep the workflow's file name: the npm trusted publisher is bound to it.
- The published package holds only `dist/**/*.js`, `package.json`, `README.md`, `LICENSE` and `CHANGELOG.md`. Shipping any other file means updating the allowlist in `scripts/check-pack.js` and `files` in `package.json`.
