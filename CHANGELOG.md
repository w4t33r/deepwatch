# Changelog

All notable changes to deepwatch. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0.0, any release
may change the hijack points, the report format or exit-code policies: such changes are
marked **Breaking** here, so pin an exact version.

## [Unreleased]

## [0.4.1] - 2026-12-22

### Added

- `--sarif <file>`: the findings as SARIF 2.1.0 for GitHub code scanning, one alert per
  advisory or signal of a package.
- `--allowlist <file>` for `scan` and `inspect`: accepted risk, as exact versions with the
  advisories or signals it is about, a reason and a last day. It stays in the report
  (`allowed`), and does not fail the scan. Malware cannot be allowed.
- The GitHub step summary draws how each failing package gets into the project: a Mermaid
  diagram, which GitHub renders itself, with the shortest chain from a direct dependency.
  The JSON report has the chain as `introducedPath`.
- `binding.gyp` is read: npm builds a package that has one without any install script, and
  the commands in the file run then, as in the Phantom Gyp worm of June 2026. The code they
  start is checked like any install script, and a payload in the file itself is the new
  signal `risky-build-file` (+40).
- Install-time code that starts writing editor or AI agent settings which run commands, or
  deletes its own file, counts for `install-capability-added` (+40).
- `risky-install-script` (+30) also covers a hook that runs or installs a package that is
  not in the lockfile (`npx`, `pnpm dlx`, `bunx`, `npm install <name>`).
- `runtime-capability-added` (+30, two kinds or more +50): code that runs when the package is
  loaded starts doing what malware does, such as running decoded code, reading tokens or
  sending requests to a new domain. npm 12 does not run install scripts by default, and
  several takeovers of 2026 work this way; @solana/web3.js 1.95.7 (2024) did too.
- `trusted-publisher-dropped` (+30): CI published the previous version, and a personal token
  this one.
- `remote-dependency` (+40): a release adds a dependency from git or a URL, whose code the
  registry never sees, as in the @tanstack takeover of May 2026.
- `bin-shadows-command` (+60): a package installs a command named `node`, `npm`, `git` or the
  like, which `npm run` then starts instead of the real one. No install script is needed.
  Checked offline for npm, Bun and Yarn 2+ lockfiles, and through the registry for recent
  versions in pnpm and Yarn 1 ones.
- `new-package` (+15): the package first appeared less than 30 days before this version.
  `publish-burst` does not count for such a package.
- `disguised-file` (+30): a new `.js` file that is a program, binary data or a script written
  as character codes.

### Changed

- **Breaking:** vulnerabilities are rated by CVSS, EPSS and CISA KEV, side by side, instead of
  a 0-100 score of our own that summed them. `--fail-on <1-100>` is gone (exit code `2`, so
  that no pipeline passes by mistake): use `--fail-on cvss:7` or `--fail-on epss:0.1`, which
  also fail on what `suspect` does. The other policies decide as before.
- **Breaking:** the JSON report has `cvss` and `epss` for a finding, and `cvss` (score, version,
  vector) for an advisory, in place of `score` and `reasons`. The CSV has `max_cvss`, and no
  `score` and `reasons`. `hijackScore` and the signals keep their points.
- A dev-only package no longer counts half: it is marked, and its ratings are shown as they are.
- SARIF `security-severity` of an advisory is its CVSS score; one in CISA KEV is tagged `cisa-kev`.
- The output of `scan` is easier to follow: what was checked, what does not block, what does
  (grouped by kind, with shared advice given once and commands on their own line), and the
  verdict in one sentence with the rule it follows. It fits the terminal, and a line on
  stderr shows progress there. `--verbose` lists every finding with its advisories and signals.
- Code hidden from a reader counts as obfuscated (`obfuscated-code`, +30): code that
  follows 150 or more spaces on its line (after nothing but indentation, only a long line), as in the @react-native-aria takeover of June
  2025, and data in runs of invisible Unicode characters, as in @aifabrix/miso-client
  4.7.2. Both passed at 20 to 40 points.
- Install scripts in Python, Ruby, Perl, PHP, Deno and tsx are searched as text, and named
  in a warning when they are not in the package. They were skipped without a word.
- `provenance-source-changed` also fires for a build from an unusual branch, or one started by
  an event that outsiders can trigger. Valid provenance does not prove a clean release.
- The cache formats are version 5 (content) and 7 (registry): cached versions are read again.

### Fixed

- A scan no longer ends with exit code 2 when npm serves a broken provenance attestation, as
  it does for chart.js 4.6.2 (`OK` instead of JSON). A warning says that the provenance of
  that package was not compared.

## [0.4.0] - 2026-12-22

### Added

- Lockfile checks for a git repository or a local tarball that the project did not ask for
  (`lockfile-undeclared-url`, +60) and for another package in place of a direct dependency
  (`lockfile-name-mismatch`, +60). Package managers install such an entry even from a
  frozen lockfile. A dependency that itself depends on a git repository is flagged too, as
  one that depends on a plain URL already was.
- The project's `workspaces` folders, `overrides`, `resolutions` and `pnpm.overrides` count
  as what it asks for.

### Changed

- The cache is now in the user's cache folder (`~/.cache/deepwatch` on Linux) instead of
  `.deepwatch-cache` in the scanned one, where a pull request could commit a cache that
  hides a malicious version. In CI, change the path of the cache step, or pass
  `--cache-dir`. A leftover `.deepwatch-cache` is reported and not read.
- Newly obfuscated code is worth 30 points instead of 25, so with a fresh release it
  fails `--fail-on suspect`: a takeover that adds no install script used to pass at 45.
- The content check follows install code all the way: through `npm run`, `cd`, `node .`,
  preloaded modules, inline code, shell scripts, scripts started from code, and requires
  at any depth (up to 2,000 files). A NUL byte or megabytes of padding no longer hide a
  file. A shell script that starts to download counts too. What cannot be read is named
  in a warning. The content cache format is version 2.

### Fixed

- A connection lost while a response is read is retried, where it ended the scan with
  exit code 2. `Retry-After` is respected, up to 30 seconds.
- A scan of a large lockfile no longer searches the whole package list for each package.
- `inspect` now checks for typosquatting and dependency confusion, as a scan does. It
  could pass a version that a scan fails.
- pnpm: a URL written as the `version` of a direct dependency counted as asked for by the
  project, though pnpm does not compare it with `package.json`. Only the specifier counts.
- An alias of a package whose name starts with `v` or a digit (`npm:vue@3`) was read as a
  version range, and `npm:latest` in a Yarn 2+ lockfile as a package named `latest`.
- The second release of a takeover was compared with the first, so it showed nothing new
  and passed, and the advice was to pin the first one. A version within the cooldown is
  now compared with the last version published at least a cooldown before it, for every
  signal and for the content check.
- The registry cache no longer changes a verdict. Signals read while a version was fresh
  (a new publisher, a publish burst) stayed with it for good, and a version that npm
  removed after it was cached was never reported. Versions within the cooldown are now
  looked up on every scan, cached ones are judged by their age today, and each gets a
  `HEAD` request a day. The registry cache format is version 4.

## [0.3.0] - 2026-12-21

### Added

- Hijack signals: an install command that fetches and runs something, decodes a payload
  or runs inline code that reaches out (+30 when new or changed since the previous
  version, shown with no points when it is not); the first release in more
  than a year (+20); two or more other release versions within 24 hours (+15). The
  last two are looked up within the cooldown.
- A content check of suspicious versions: for a version uploaded in the last 30 days
  with a hijack signal or an install script, the tarball and the previous version's are
  downloaded (never run or extracted to disk) and compared. Signals: a tarball that does
  not match the lockfile integrity (+60), a `package.json` inside that disagrees with
  the registry metadata (+50), install-time code that newly reads credentials,
  evaluates decoded code or starts to run commands and use the network (+40), newly
  obfuscated code (+25), a new executable (+25). At most 20 packages per run.
  `--no-content` turns it off; `summary.contentChecked` counts the packages read, and
  `inspect` shows a Contents section.
- Dependency confusion: a package from a private registry whose name npmjs also has, at
  another version (+40), or at this very version while its scope is sent to the private
  registry by an `.npmrc` (+40). Unscoped private names nobody owns on npmjs are
  listed in a warning. Mirrored public packages are remembered in `confusion.json`.
- Typosquatting (+25): the project's own dependency names and newly added ones that
  differ from a popular package only by separators, by a `js`/`node` affix, by
  look-alike letters or by one letter (6+ letters). Offline, against about 7,900
  popular names from npm-high-impact; 0.62% of legitimate high-impact packages are
  flagged.

- Each finding names the project's direct dependencies it comes in through
  (`introducedBy`, at most 5, and `introducedByCount`), from the lockfile's dependency
  graph in every format; a direct dependency names itself. The action block shows it as
  `via`, and the advice says which direct dependency to upgrade, or to override the
  package in. CSV has a new last column, `introduced_by`.

### Fixed

- `npm:4.3.4` in a Yarn 2+ lockfile is a range, not an alias: the package keeps its name.

### Changed

- The install commands of every version uploaded in the last 30 days with an install
  script are read (one request each, cached), not only new ones.
- The registry cache format is version 3: cached registry facts are fetched once more.

## [0.2.0] - 2026-12-21

### Added

- Lockfile checks, on every copy of every package and offline: a `resolved` URL that
  names another package or version, a registry-shaped URL on a host that is not a
  configured registry, or a plain URL the project did not ask for (+60 each); plain
  http (+30); a missing integrity hash in a lockfile that records them (+20).
- `--registry <url>`, repeatable. The `registry` and `@scope:registry` settings of the
  `.npmrc` next to the lockfile and of `$npm_config_userconfig`, and
  `$npm_config_registry`, are read too.
- Each signal in the JSON report has a stable `code`, and the summary counts
  `lockfileIssues`.
- `ACTION REQUIRED` below the table: for each package that meets `--fail-on`, most
  serious first, where it is in the lockfile, the evidence with advisory links, and
  what to do (with a safely quoted `git log -S` or `npm diff` command where it helps).
  Findings record the `previous` version, and lockfile URL signals their `url`.
- Colors in a terminal: failing rows, the action block and the verdict. `NO_COLOR` and
  `FORCE_COLOR` are honored.
- `deepwatch inspect <name@version>`: one version's registry history with no age limit
  (publish times, versions published within 24 hours, size, install scripts in full,
  dependency changes, provenance of both versions, a new publisher, deprecation), its
  advisories and its score, with the exit code of a scan. `--lockfile` adds its entries
  in a lockfile, checked for tampering. `HIJACK?` advice now points to it.
- In GitHub Actions: an annotation per finding on its lockfile line (errors with what
  to do for failing ones, warnings for the rest, at most 10 of each), and a Markdown
  step summary. `--no-github` turns them off, `--github` turns annotations on
  elsewhere. Findings record their lockfile `line`.
- Hijack signals: a new dependency in a patch or minor release (+25), the first release
  by an npm account that published no earlier version (+25, within the cooldown; a
  trusted publisher does not count), provenance from another repository or workflow
  than the previous version (+30). Only a yes/no is kept about the publisher, never a
  name.

### Changed

- A tampered lockfile entry now fails `--fail-on suspect`. Before, a package resolved to
  another URL passed with a "not checked" warning, or was checked as if it were the
  package it claimed to be.
- A URL with a lockfile problem is not requested by the registry check.
- The registry cache format is version 2: cached registry facts are fetched once more.
- Text from the lockfile, the registry and advisories is printed without control,
  zero-width or bidi characters: in the table, the CSV, warnings and errors.

### Fixed

- Package metadata links to the renamed repository, w4t33r/deepwatch-cli.
- The GitHub Actions example in the README checks out the repository first.

## [0.1.0] - 2026-12-20

First release.

### Added

- `deepwatch scan` for `package-lock.json` / `npm-shrinkwrap.json` (v2, v3),
  `pnpm-lock.yaml` (v6, v9, two-document pnpm 11+ files), `yarn.lock` (Yarn 1 and
  2+) and `bun.lock`; without an argument it finds the lockfile in the current folder.
- Advisories from OSV, with malware detection.
- CISA KEV and EPSS with a 30-day trend, cached for 24 hours; `deepwatch update`
  and `--offline` for CI.
- Registry hijack signals: removed version, new install script, dropped provenance,
  size jump, fresh release (`--cooldown`).
- A 0-100 score with a reason for every point; `--fail-on` policies `suspect`
  (default), `kev`, `malware`, `none` or a score.
- Table, JSON (`--json`) and CSV (`--csv`) output; exit codes 0 pass, 1 fail,
  2 error.
- `deepwatch --version`, and the version in the JSON report.

[Unreleased]: https://github.com/w4t33r/deepwatch-cli/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/w4t33r/deepwatch-cli/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/w4t33r/deepwatch-cli/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/w4t33r/deepwatch-cli/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/w4t33r/deepwatch-cli/releases/tag/v0.1.0
