# Contributing to deepwatch

Bug reports, false alarms, missed attacks and pull requests are all welcome. For anything
bigger than a small fix, open an issue first, so that you do not build something that does not
fit. Security problems go through [SECURITY.md](SECURITY.md), not a public issue. Everyone here
follows the [code of conduct](CODE_OF_CONDUCT.md).

New here? Look at the issues labeled
[good first issue](https://github.com/w4t33r/deepwatch-cli/labels/good%20first%20issue).

## Set up

You need Node.js 24 or newer (`nvm use` reads `.nvmrc`).

```sh
git clone https://github.com/w4t33r/deepwatch-cli.git
cd deepwatch-cli
npm ci                      # dev dependencies only; install scripts are off (.npmrc)
node src/cli.ts scan        # run from source, no build step
npm run check               # type check, then all tests
```

One test file, or tests by name:

```sh
node --test test/lockfile/npm.test.ts
node --test --test-name-pattern="aliases" "test/**/*.test.ts"
```

CI also runs `npm run build` and `npm run check-pack` (what the npm package holds), and scans
this repository's own lockfile with deepwatch before installing anything.

## Where things are

| Folder or file | What it does |
| --- | --- |
| `src/main.ts` | arguments, exit codes, files written |
| `src/scan.ts`, `src/inspect.ts` | the two main commands, which run the same checks |
| `src/lockfile/` | one parser per format, the dependency graph, tampering checks |
| `src/advisories/`, `src/intel/` | OSV, CVSS; CISA KEV and EPSS |
| `src/registry/` | hijack signals from npm metadata, typosquats, dependency confusion |
| `src/content/` | what suspicious tarballs contain |
| `src/score.ts`, `src/actions.ts` | what fails a scan, and the advice for it |
| `src/terminal.ts`, `src/github.ts`, `src/sarif.ts`, `src/report.ts` | the outputs |

[CLAUDE.md](CLAUDE.md) describes the architecture in detail, with the reasons behind it. It is
written for a coding assistant, but it is the best description for people too.

## Rules

- **No runtime dependencies.** A scanner for supply chain attacks should not have a supply chain.
- **Never run or extract a package.** Tarballs are read in memory only.
- **Never a silent pass.** What could not be checked is a warning, or exit code `2`.
- **Input is hostile.** Lockfiles, registry answers and package files may be written by an
  attacker. Print text from them through `clean()`, and keep regular expressions linear.
- **Tests make no network calls.** Use `test/helpers/fake-fetch.ts`, and pass `env` explicitly.
- **Erasable TypeScript only**, because Node runs the sources directly: no `enum`, `namespace`
  or constructor parameter properties. Imports use the `.ts` extension.
- **No malware in the repository**, not in fixtures or issues either. Write a harmless example
  with the same shape.

## Add or change a check

A rule that flags honest releases is worse than no rule: people turn the tool off. So:

1. Name the attack it is for, best with a public analysis.
2. Try it on popular packages, the latest version against the one before it, and write in the
   pull request how many you tried and how many it flagged.
3. Add the signal code to `SignalCode` (`src/types.ts`), its points next to the check, and its
   title to `RULES` (`src/sarif.ts`). Codes are public: never rename one.
4. Make it run in both `scan` and `inspect`.
5. If it changes what a cache holds, raise the `CACHE_VERSION` of that cache.
6. Update the tables in `README.md`.

## Pull requests

- Branch from `main`, and keep one topic per pull request.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`,
  `docs:`, `test:`, `ci:`, `build:`, `chore:`.
- Add a line under `[Unreleased]` in `CHANGELOG.md` when users notice the change.
- Leave the version in `package.json` alone: changing it on `main` publishes a release.

By contributing you agree that your work is under the [MIT license](LICENSE).

## Releases (maintainers)

In a pull request, rename `[Unreleased]` in `CHANGELOG.md` to `[X.Y.Z] - <date>`, start a new
empty `[Unreleased]`, set the version, and update the pinned version in `README.md`:

```sh
npm version X.Y.Z --no-git-tag-version
git commit -am "chore: release X.Y.Z"
```

Merging it is the release. The Release workflow sees a version that is not on npm yet, runs the
checks, publishes with npm trusted publishing (no npm token is stored anywhere), then tags
`vX.Y.Z` and creates a GitHub release from the CHANGELOG section. A push to `main` that leaves
the version alone publishes nothing. npm needs a few minutes until the new version can be
installed.
