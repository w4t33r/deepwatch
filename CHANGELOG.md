# Changelog

All notable changes to deepwatch. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0.0, a minor version may change
the score, the report format or exit-code policies; a patch version does not.

## [Unreleased]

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

[Unreleased]: https://github.com/w4t33r/deepwatch-cli/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/w4t33r/deepwatch-cli/releases/tag/v0.1.0
