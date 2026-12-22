# deepwatch

osv-scanner tells you what is vulnerable. deepwatch tells you what to fix first, and
which package looks like it was just hijacked.

It is built to run in CI **before** `npm ci` / `pnpm install` / `yarn install` /
`bun install`: it reads the lockfile and registry metadata, and never installs or runs
a dependency. Only for a version that already looks suspicious does it download the
tarball, to read what it contains; nothing in it is run or written to disk.

[![npm](https://img.shields.io/npm/v/deepwatch-cli)](https://www.npmjs.com/package/deepwatch-cli)

> Status: early work (0.x). Works today: npm, pnpm, Yarn and Bun lockfiles, OSV advisories,
> CISA KEV, EPSS with a 30-day trend, registry hijack signals, a content check of
> suspicious tarballs, lockfile tampering checks, CVSS ratings, an allowlist, text/JSON/CSV/SARIF output and CI exit codes.

## Install

Requires Node.js 24 or newer. No runtime dependencies, no install scripts.

```sh
npx deepwatch-cli@0.4.0 scan          # run once, without installing
npm install -g deepwatch-cli          # or install the `deepwatch` command
```

The npm package is `deepwatch-cli` (npm refuses the bare name `deepwatch` as too close
to an existing package); it installs the command `deepwatch` (and the alias
`deepwatch-cli`, so `npx deepwatch-cli` works).

Pin the exact version in CI (`deepwatch-cli@0.4.0`, not `@latest`): a scanner
for hijacked packages should not itself be pulled in at whatever version is newest.

## Usage

```sh
deepwatch scan                          # the lockfile in the current folder
deepwatch scan path/to/pnpm-lock.yaml --json report.json --csv report.csv
deepwatch scan --fail-on cvss:7         # also fail on vulnerabilities with CVSS 7 or more
deepwatch inspect ua-parser-js@0.7.29   # look into one package version
deepwatch update                        # refresh the KEV/EPSS cache
deepwatch --version
```

```
deepwatch 0.5.0  package-lock.json

  ✔ Lockfile    6 packages, no sign of tampering
  ✖ Advisories  4 packages with known problems: 2 with malware
  ✖ Registry    2 packages with something unusual: 2 removed by npm
  ! Not checked 1 package from git, files or URLs (see the warning)

Does not block  2 packages, most serious first
  minimist@1.2.5  vulnerability, CVSS 9.8 CRITICAL, EPSS 4.6%, fixed in 1.2.6
  lodash@4.17.20  4 vulnerabilities, up to CVSS 8.1 HIGH and EPSS 21%, fixed in 4.18.0

✖ MALWARE  2 packages: known malicious code, or a version npm removed

  flatmap-stream@0.1.1 (dev)
    where  package-lock.json:16, comes in through event-stream@3.3.6
    why    GHSA-9x64-5r7x-2q53: Malicious Package in flatmap-stream,
           https://osv.dev/vulnerability/GHSA-9x64-5r7x-2q53
           version removed from the npm registry
    do     Do not install it. Remove it: upgrade or drop event-stream@3.3.6, which pulls it in.

  ua-parser-js@0.7.29
    ...

  For all 2
    Any machine or CI runner that installed it is compromised: rotate the tokens and keys it could
    read.

✖ FAIL  2 of 6 packages block this install; 1 not checked
        --fail-on suspect blocks malware, exploited vulnerabilities and likely takeovers (50+)
```

It reads from top to bottom, and the end is what stays on screen: what was checked, what
does not block, what does (the most serious kind last), and the verdict.

`Does not block` has one row per package: what is known about it (see
[Vulnerability ratings](#vulnerability-ratings) and [Hijack signals](#hijack-signals)). `fixed in`
is one version that closes every advisory of the package. Without `--verbose` it stops
after 15 rows and says how many are left; accepted risk is always shown. `--verbose` also
lists every advisory with its rating and the points of every signal. Packages from git,
local files or plain URLs are not checked for advisories (an advisory for a registry name
does not apply to them) and are listed in a warning; a plain URL that the project did not
ask for is a [lockfile problem](#lockfile-checks).

Packages that meet `--fail-on` are grouped by kind: `MALWARE` (an advisory, or a version npm
removed), `LOCKFILE` (an entry that fetches something else; with the `git log` command that
finds the change), `HIJACK?` (a likely takeover; pin the previous version and `npm diff`
against it), `EXPLOITED` (in CISA KEV) and `VULNERABLE`. Advice that holds for the whole
group is given once below it. Commands are on a line of their own and quote what came from
the lockfile, so they are safe to paste. `where` is the line in the lockfile, and the direct
dependencies of the project that a package comes in through (or that it is one), from the
lockfile's dependency graph, so the advice says which of your own dependencies to upgrade,
or to override the package in. The JSON report has them as `introducedBy` (at most 5, with
`introducedByCount`), the CSV as `introduced_by`. For a failing package the JSON also has
`introducedPath`, the shortest chain from a direct dependency down to it. Yarn 1 records no
roots of its own: there they come from the `package.json` next to the lockfile.

In a terminal, a line shows what the scan is doing, and the output is colored and fits the
window (at most 100 columns). For a script, use `--json`: this text may change. `NO_COLOR`
turns colors off; `FORCE_COLOR=1` turns them on where there is no terminal, as in CI
logs (`FORCE_COLOR=0` turns them off).

## Lockfiles

| Lockfile | Versions | Dev / optional |
| --- | --- | --- |
| `package-lock.json`, `npm-shrinkwrap.json` | lockfileVersion 2 and 3 (npm 7+) | from the lockfile |
| `pnpm-lock.yaml` | lockfileVersion 9 (pnpm 9+) and 6 (pnpm 8) | from the graph (9), from the lockfile (6) |
| `yarn.lock` | Yarn 1 and Yarn 2+ | not recorded: all treated as production, with a warning |
| `bun.lock` | lockfileVersion 0-3 (Bun 1.2+) | from the graph |

Without an argument, `scan` uses the lockfile in the current folder, and stops with
exit code `2` if there are lockfiles of two package managers. The binary `bun.lockb`
is not read: `bun install --save-text-lockfile --frozen-lockfile --lockfile-only`
writes `bun.lock` next to it. pnpm 7 and older (lockfileVersion 5) are not supported.

The YAML of `pnpm-lock.yaml` and Yarn 2+ is read by a strict parser of the subset
those tools write: anchors, tags, duplicate keys or odd indentation stop the scan
with exit code `2` rather than risk a package going unread.

## Options

| Option | Meaning |
| --- | --- |
| `--fail-on <policy>` | `suspect` (default: malware, KEV, or hijack signals worth 50+), `kev`, `malware`, `none`, or `suspect` plus a limit for vulnerabilities: `cvss:7` (CVSS 7 or more), `epss:0.1` (EPSS 10% or more) |
| `--cooldown <hours>` | a release younger than this counts as fresh, default `72` |
| `--no-github` | no annotations and no step summary in GitHub Actions (`--github`: annotations elsewhere) |
| `--registry <url>` | a registry that lockfile URLs may point to, besides npmjs and the `.npmrc` settings; repeatable |
| `--allowlist <file>` | accepted risk: listed findings do not fail the scan until a date (see [Accepted risk](#accepted-risk)) |
| `--verbose` | list every finding, with its advisories and signals |
| `--json <file>` | full report; `-` prints it to stdout |
| `--csv <file>` | one row per flagged package |
| `--sarif <file>` | findings for GitHub code scanning (see [Code scanning](#code-scanning)) |
| `--offline` | KEV and EPSS from the cache only; OSV and the registry are still queried |
| `--no-content` | do not download suspicious tarballs to compare their contents |
| `--cache-dir <dir>` | cache for KEV, EPSS and registry facts, default the user's cache folder (see [Data sources and cache](#data-sources-and-cache)) |
| `--osv-url <url>` | OSV API base, default `https://api.osv.dev` |

Exit codes: `0` pass, `1` at least one finding meets `--fail-on`, `2` error (bad
input, a service down, bad arguments): no verdict, never a silent pass.

## Vulnerability ratings

A known vulnerability is rated by three public sources, shown side by side and never
summed into a number of our own, because they answer different questions:

| Source | Question | Shown as |
| --- | --- | --- |
| [CVSS](https://www.first.org/cvss/) (FIRST) | How bad is it if someone uses it? | `CVSS 7.5 HIGH`: 0-10, with the rating the standard gives it (LOW from 0.1, MEDIUM from 4, HIGH from 7, CRITICAL from 9) |
| [EPSS](https://www.first.org/epss/) (FIRST) | How likely is it to be exploited in the next 30 days? | `EPSS 0.12%`, with `up from ...` when it rose by 5 percentage points or more in 30 days |
| [KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (CISA) | Do attackers already use it? | `in CISA KEV since ...` |

The CVSS score is computed from the advisory's vector: the base score for 3.0 and 3.1, and
for 4.0 with its threat metric, as GitHub does. With both, 4.0 counts. A package shows the
highest CVSS and the highest EPSS of its advisories, which may come from different ones;
`--verbose` and the JSON report list each advisory.

Findings are ordered by malware, KEV, hijack score, CVSS and then EPSS. By default only
malware, KEV and likely takeovers fail a scan. To fail on more, pick one limit:
`--fail-on cvss:7` or `--fail-on epss:0.1` (a probability of 10%). Both also fail on
everything the default does. A dev-only package is marked `(dev)` and treated like any
other: `npm ci` installs it in CI, and dev tools run on developer machines.

Missing data is shown as missing, never as low risk. Without a CVSS vector, `cvss:` uses
the lowest score that GitHub's level stands for (HIGH is 7). An advisory that a limit has
no number for is named in a warning. Malware (a `MAL-` advisory or CWE-506) has no rating
and always fails, except with `--fail-on none`.

## Hijack signals

Advisories only cover what someone has already reported. A package taken over an
hour ago has none yet, so deepwatch also compares each installed version with the
version before it on the registry, and looks for what a takeover tends to change.
A takeover often publishes twice, and the second release looks just like the first. So
a version within the cooldown is compared with the last one that came out at least a
cooldown before it (with the version right before, if there is none), and `npm diff` and
the version to pin name that one too. Past the cooldown it is the version right before:
telling when each one came out takes the full packument, which is only read within it.

| Signal | Points |
| --- | --- |
| The version was removed from the npm registry (npm removes malware) | +60 |
| A new `preinstall` / `install` / `postinstall` the previous version did not have | +40 |
| An install command that pipes a download into a shell, downloads a file, runs PowerShell, opens `/dev/tcp`, decodes base64, or runs inline code that reaches out (`node -e` with `https`, `child_process`, `process.env`, ...), or runs or installs a package that is not in the lockfile (`npx`, `pnpm dlx`, `npm install <name>`), new or changed since the previous version | +30 |
| No provenance, while the previous version had it | +30 |
| Provenance names another repository or workflow than the previous version's, a branch that does not look like a release branch, or an event that outsiders can trigger (`pull_request_target`, `issue_comment`) | +30 |
| Published with a personal token, while CI published the previous version (npm trusted publishing; within the cooldown, and not together with missing provenance) | +30 |
| A new dependency from git or a URL instead of the registry (not counted as a new dependency as well) | +40 |
| The first release by an npm account that published no earlier version (within the cooldown) | +25 |
| A new dependency in a patch or minor release (a breaking release may add them) | +25 |
| Unpacked size grew 5x or more, and by at least 100 KB | +25 |
| Published less than `--cooldown` hours ago (default 72) | +20 |
| The first release of the package in more than a year (within the cooldown) | +20 |
| Two or more other release versions published within 24 hours of it (within the cooldown) | +15 |
| Installs a command named like one that scripts expect from the system or the package manager (`node`, `npm`, `git`, `curl`, ...): `node_modules/.bin` comes first in the PATH of `npm run`, so its file runs instead | +60 |
| The package itself first appeared less than 30 days before this version (within the cooldown; then a burst does not count) | +15 |

The signals add up to a hijack score, capped at 100. No public standard rates how much a
release looks like a takeover, so these points are a heuristic of deepwatch: they are not
comparable to CVSS, and each one is listed. `--fail-on suspect` fails from 50: a
removal, or two signals together such as a fresh release with a new install script,
or a new dependency from a new publisher (event-stream 3.3.6 added flatmap-stream).
A fresh release alone (20) is reported but does not fail, nor does a fresh burst (35).
A revival counts the time since the package last published any version, so a backport
to an old release line is not one; coa 2.0.3 came three years after 2.0.2, with a new
install script. The install command check reads only the command in `package.json`,
for every recent version with an install script, not only new ones; a risky command the
previous version had verbatim is shown with no points, so a package that has always
installed that way does not fail on every fresh release, while a hook rewritten into a
payload still does (+30 with `fresh` is 50). Dev dependencies get no
discount here: CI installs them and runs their install scripts. The text of a new
install script is shown with control characters stripped, so it cannot inject
terminal escape sequences.

A publisher that is a trusted publisher (OIDC from a CI workflow) does not count as a
new account: moving to it is a hardening. The provenance repository and workflow are
read from the attestation the registry links to, and so are the branch and the event; deepwatch does not verify its
signature (npm does that when the version is published).

Cost: one `HEAD` request per package. Only versions uploaded in the last 30 days get
the abbreviated packument for the comparison, plus both attestations when both
versions have provenance, and their own manifest when they have an install script; only uploads within the cooldown get the full packument for
an exact publish time and the publishers. Results are cached by tarball URL, except
for versions within the cooldown, which are looked up on every scan. A cached version
costs one `HEAD` a day, to notice that npm removed it, and is judged by its age today:
the cache never changes the verdict of a scan, except that a removal can go unnoticed
for up to a day. Packages are checked on the registry they were resolved from; a private
registry that refuses access is listed in a warning, not flagged. pnpm, Yarn 2+ and
Bun do not record the registry of a package, so npmjs is assumed: when npmjs has
no package of that name at all (a private package), that is a warning too, and only
a missing version of a package npmjs knows counts as removed. Only the fields
above are kept: dependency names, the provenance repository and workflow, and whether
the publisher is new, but never maintainer or publisher names and e-mails.

## Package contents

Metadata shows a takeover only when it changes something visible: a new install
script, a new publisher. Malware added to an install script the package already had
changes none of that. So for each version that a scan reads closely, deepwatch also
downloads its tarball and the previous version's, and compares what they contain. A
version is read closely when it was uploaded in the last 30 days and has a hijack
signal or an install script: usually a handful of packages. At most 20 are read per
run (the rest are named in a warning), and a tarball over 32 MB is skipped.

| Problem | Points |
| --- | --- |
| The tarball does not match the lockfile's integrity hash | +60 |
| The `package.json` inside the tarball has install scripts or dependencies the registry metadata does not show (npm runs the tarball's scripts) | +50 |
| Code run at install time newly reads tokens or credentials (`.npmrc`, `NPM_TOKEN`, `~/.ssh`, all of `process.env`), evaluates decoded code, writes editor or AI agent settings that run commands (`.claude/settings`, `.vscode/tasks.json`), deletes its own file, or starts to both run commands and use the network | +40 |
| A `binding.gyp` with a payload: a command that hides its output and prints a made-up file name, Python that reaches for the system, or text spelled in character codes | +40 |
| Code that runs when the package is loaded newly does one of the things below; two or more at once | +30; +50 |
| A new `.js` file that is not JavaScript source: a compiled program, binary data, or a script written as thousands of character codes next to `eval` | +30 |
| A new or changed file with obfuscated code: javascript-obfuscator names (`_0x1a2b`), code pushed out of sight behind 150 or more spaces (at the start of a line, only a long line), or 16 or more invisible Unicode characters in a row | +30 |
| A new executable (ELF, Mach-O, Windows PE) not named `.js` | +25 |

Code run at install time is what the install hooks name (`node install.js`,
`sh setup.sh`, inline `node -e`, another script through `npm run`), and every file of the
package that this code loads or starts, all the way down. A package with a `binding.gyp`
needs no install script: npm builds it with node-gyp (npm 12 only when allowed), and
reading that file already runs the commands in it. deepwatch follows those too, unless
`package.json` has `"gypfile": false`. Scripts in other languages (Python, Ruby,
TypeScript) are searched as text. When a hook names a file that
is not in the package or is a compiled program, or its code loads more than 2,000 files,
a warning says so. The checks compare it with the previous version, so a package that
has always downloaded its binary at install time (esbuild, sharp) is not flagged, while
one that starts reading `~/.npmrc` is. A first release is judged on its own: what counts there is
reading credentials, evaluating decoded code, editor settings and self-deletion. Each finding names the file and line.
Obfuscated code in a release within the cooldown fails `--fail-on suspect` (30 + 20) even
without an install script: it runs as soon as something loads the package.

npm 12 no longer runs install scripts by default, so attackers put the payload into code
that runs on `import`. Any package may use the network, so for that code deepwatch looks
only for what an honest release rarely starts doing, in new and changed `.js` files, and
only counts what no file of the previous version did:

- runs decoded or downloaded code (`eval(atob(...))`, `new Function('require', ...)`,
  `.then(eval)`, `base64 --decode` in a shell command);
- starts a Node process that outlives it (`detached`);
- reads tokens or credentials;
- contacts an address malware uses: Telegram bots, webhook.site, raw pastes and gists,
  IPFS, tunnels, public blockchain nodes, a bare public IP address, the Bun download;
- sends requests to a domain that the previous version did not mention, when the address
  is written in the call (`fetch("https://...")`);
- writes editor or AI agent settings that run commands, or ships such a file;
- deletes itself.

A first release has nothing to compare with, so only decoded code, those addresses and
self-deletion count there. A single one fails a release within the cooldown (30 + 20). On the
latest releases of 909 popular packages none of these rules fires.

Tarballs are read in memory: nothing is extracted to disk, paths cannot point outside
the package, and a gzip bomb or an archive with too many entries is refused with a
warning. A download that fails is a warning too, never a pass in disguise: the report
says which packages were not read. `--no-content` turns the check off.

## Accepted risk

A finding the team has looked at and lives with for now goes into a JSON file, passed as
`--allowlist <file>` to `scan` or `inspect`:

```json
{
  "allow": [
    {
      "package": "lodash@4.17.20",
      "ids": ["GHSA-35jh-r3h4-6jhm"],
      "reason": "template() is not used",
      "expires": "2027-03-01"
    }
  ]
}
```

Every field is required. `package` is one exact version, and `ids` are advisory ids, CVEs
or signal codes from the JSON report, so anything new about the same version still fails.
`expires` is the last day the entry holds (UTC). A signal about a lockfile URL also needs
`"url"`, exactly as the report gives it: the entry must not cover the next URL someone
puts there.

What is allowed stays in the report, with its rating, reason and date; only the verdict and
the advice leave it out. An entry that has expired or matches nothing is a warning,
and a mistake in the file stops the scan with exit code `2`. Malware and versions that npm
removed cannot be allowed.

The file is never picked up by itself: a repository could otherwise allow its own
findings. A pull request can still edit a file your CI passes, so have changes to it
reviewed (`CODEOWNERS`), as with the lockfile.

## Inspect a package

`deepwatch inspect <name@version>` looks into one version, for deciding whether it was
hijacked, before adding it or after a scan flagged it:

```
ua-parser-js@0.7.29
  page          https://www.npmjs.com/package/ua-parser-js/v/0.7.29

Registry
  status        removed from the registry (npm removes malware this way)
  published     2021-10-22 12:15 UTC, 1886 days ago
  previous      0.7.28, 2021-04-10 14:42 UTC
  nearby        5 other version(s) within 24 h: 0.8.0 (2021-10-22 12:16 UTC), 1.0.0 (2021-10-22 12:16 UTC), ...

Advisories
  GHSA-pjwm-rvh2-c87w MALWARE: Embedded malware in ua-parser-js
  ...
```

For a published version it shows the publish time and the previous version's, other
versions published within 24 hours (a takeover often publishes several at once), size
and file count against the previous version, install scripts in full, dependencies
added, removed or with a new range, the provenance repository and workflow of both
versions, whether the publisher is a new npm account (the name is not shown), and any
deprecation. Then the OSV advisories with their ratings, the hijack score and, if it fails, what to do.

Unlike a scan, these registry facts have no age limits, but the hijack score and the exit code
are the ones a scan would give, typosquatting and dependency confusion included (the
latter with `--registry <url>` or a `--lockfile` that names the private registry):
`inspect` exits `1` when the version meets `--fail-on`. With `--lockfile <file>` it also
lists the package's entries in that lockfile and checks them for tampering; a URL from
the lockfile is never requested. `--registry <url>` asks another registry than npmjs.
`--json`, `--offline`, `--cache-dir`, `--cooldown` and `--osv-url` work as for `scan`.

## Lockfile checks

A lockfile is easy to change in a pull request and hard to review: a `resolved` URL
that points somewhere else looks like any other line, and `npm ci` installs from it.
deepwatch checks every copy of every package in the lockfile, offline:

| Problem | Points |
| --- | --- |
| The URL is on a registry but names another package or version (`registry.npmjs.org/@evil/lodash/-/lodash-4.17.21.tgz` for lodash) | +60 |
| A registry-shaped URL on a host that is not a configured registry | +60 |
| A plain URL, a git repository or a local tarball that no package.json of the project asks for | +60 |
| Another package installed in place of a direct dependency (the project asks for `lodash@^4`, the entry is `evil`) | +60 |
| The URL uses plain `http://` | +30 |
| No integrity hash, in a lockfile that records them for other packages | +20 |

The points add to the hijack score, so each of the first four fails `--fail-on suspect`.
A URL with one of those problems is never requested, not even for the registry check.
The JSON report gives every signal a stable `code`, such as `lockfile-url-mismatch`.

Configured registries are npmjs and yarnpkg; the `registry` and `@scope:registry`
settings of the `.npmrc` next to the lockfile and of the user config npm reads
(`$npm_config_userconfig`, which npm and npx set); `$npm_config_registry`; and every
`--registry <url>`. On npmjs and yarnpkg a tarball path must be exactly
`<name>/-/<name without its scope>-<version>.tgz`. Other registries shape their URLs
their own way (Artifactory, GitHub Packages), so there the path must name the package
and the version.

What the project asks for comes from the lockfile's root and workspaces (npm, pnpm, Bun,
Yarn 2+) and from the `package.json` next to the lockfile, its `workspaces`, `overrides`
and `resolutions`: a frozen install checks those against `package.json`. It does not
check that the entry matches: npm 11, pnpm 9, Yarn 1 and Bun install a git repository or
a tarball that an edited entry points to, and every one of them, npm 12, pnpm 12 and
Yarn 4 included, installs another package under the name of the one asked for. The
dependency specs that a dependency's entry claims are only written in the lockfile, so
they are not trusted: a registry package that depends on a plain URL is flagged too,
which is also how some malware fetches its payload from outside the registry.

Yarn 2+ records neither tarball URLs nor npm integrity hashes, so only the checks of the
source and of the name apply to it. Yarn 1 records no roots, but there the tarball URL must
name the package. A git repository is compared by host and path, not by commit, and local
folders are not checked: their files are in the repository. Text from the lockfile, the
registry and advisories is printed without control, zero-width or bidi characters.

## Typosquatting

The names the project itself depends on (its lockfile root, workspaces and
`package.json`), and the names a release newly added as dependencies, are compared
offline with about 7,900 popular npm names: the 5,000 most downloaded and the ones most
packages depend on, from [npm-high-impact](https://github.com/wooorm/npm-high-impact)
(MIT). A popular name itself is never flagged.

| Looks like a popular package because | Points |
| --- | --- |
| Only separators differ (`crossenv`, `babelcli`) | +25 |
| A popular name with `js` or `node` around it (`nodemailer-js`, `node-lodash`) | +25 |
| Letters that look alike (`rnocha`, `1odash`) | +25 |
| One letter off, for names of 6 letters or more (`mongose`, `expres`); a trailing `s` or digit added is not counted | +25 |

Measured on the 15,000 high-impact packages outside the list (all legitimate), 0.62%
are flagged; of 38 known typosquats (the 2017 crossenv campaign and others), 27 are
caught, and most of the rest imitate names that are not npm packages (ffmpeg, opencv).
A typosquat does not fail `--fail-on suspect` alone, nor with a fresh release (45), unless the package itself is new too (60): some
legitimate packages have names close to popular ones (`wouter`, `tslog`), and they must
not fail on each of their releases. With a new install script, a new publisher or code
that newly reads credentials, it does.

## Dependency confusion

A package from a private registry whose name is free, or taken, on public npmjs is a
dependency confusion risk: an install that misses the private registry setting (a new
CI runner, a developer machine, `npm install` without the lockfile) takes the public
package. For every package the lockfile records on a registry other than npmjs,
deepwatch asks npmjs:

| Finding | Points |
| --- | --- |
| npmjs has a package of the same name but not this version: the text says whether its latest is higher | +40 |
| The package's scope is sent to a private registry by an `.npmrc`, yet npmjs has this very version | +40 |
| An unscoped name nobody owns on npmjs | warning: claim it, or move it under a scope you own |

A proxy registry (Artifactory, Verdaccio) that mirrors npmjs serves public packages too:
when npmjs has the same version, the package is taken as a mirror and remembered in
`confusion.json`. A proxy that has already served a public package under an unscoped
internal name looks just like such a mirror, and is not caught; mapping internal scopes
to the private registry in `.npmrc` closes that gap. These findings alone do not fail
`--fail-on suspect`: the lockfile still pins the private URL.

## In CI

Run deepwatch before installing dependencies, and keep the KEV/EPSS cache between runs:

```sh
npx deepwatch-cli@0.4.0 update                       # once a day, or when the cache is empty
npx deepwatch-cli@0.4.0 scan --offline --json report.json   # finds the lockfile
npm ci                                           # only runs if the scan passed
```

In GitHub Actions:

```yaml
- uses: actions/checkout@v7
- uses: actions/setup-node@v7
  with:
    node-version: '24'
- uses: actions/cache@v6
  with:
    path: ~/.cache/deepwatch
    key: deepwatch-${{ github.run_id }}
    restore-keys: deepwatch-
- run: npx deepwatch-cli@0.4.0 scan --json report.json
- run: npm ci
```

With `--offline` a scan never waits on cisa.gov or the EPSS host; a missing cache
fails the step with exit code `2` instead of passing it unchecked.

In GitHub Actions (`GITHUB_ACTIONS=true`) deepwatch also reports where a pull request
shows it:

- an annotation per finding, on its line of the lockfile (for a tampered entry, the
  line with the URL): an error with what to do for each one that meets `--fail-on`, a
  warning for the rest, at most 10 of each (GitHub's limit for a step);
- a step summary (`$GITHUB_STEP_SUMMARY`): the verdict, `ACTION REQUIRED`, a diagram of
  how each failing package gets into the project (at most 10, the shortest way to each),
  the findings and the warnings.

Annotations go to stderr, so `--json -` stays valid JSON. Text from the lockfile, the
registry and advisories is escaped: it cannot start a workflow command or put links,
images or HTML in the summary. `--no-github` turns both off; `--github` turns the
annotations on outside GitHub Actions.

### Code scanning

`--sarif <file>` writes the findings as SARIF 2.1.0. GitHub shows them in the Security tab
and on the pull request, and follows each one until it is fixed:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - run: npx deepwatch-cli@0.4.0 scan --sarif deepwatch.sarif
  - uses: github/codeql-action/upload-sarif@v4
    if: always() && hashFiles('deepwatch.sarif') != ''
    with:
      sarif_file: deepwatch.sarif
```

`always()` uploads the file when the scan fails, too; a scan that ends with exit code `2`
writes none. An alert is one problem of one package: an advisory, or a signal. It is an
error when it meets `--fail-on` and a warning otherwise. Registry signals that add up to
less than 50 are left out, since they come and go with every release, and so is what the
allowlist accepts. Private repositories need GitHub Code Security for code scanning; the
annotations and the step summary work without it.

## Data sources and cache

| Data | Source | Notes |
| --- | --- | --- |
| Advisories | [OSV](https://osv.dev) API | `querybatch`, then details per advisory |
| Exploited in the wild | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) JSON | falls back to the `cisagov/kev-data` mirror |
| Exploit probability | [EPSS](https://www.first.org/epss/) daily CSV | today's file and the one from 30 days earlier, for the trend |
| Hijack signals | npm registry metadata | tarball `HEAD`, abbreviated and full packument, provenance attestations, cached in `registry.json` |
| Package contents | the tarballs of suspicious versions and of the version before each | verdicts cached in `content.json` |

The cache is `$XDG_CACHE_HOME/deepwatch` or `~/.cache/deepwatch` on Linux,
`~/Library/Caches/deepwatch` on macOS and `%LOCALAPPDATA%\deepwatch\Cache` on Windows.
deepwatch trusts what it finds there, so with `--cache-dir` do not point it at a folder
that a pull request can change: a committed cache could call a malicious version checked.

KEV and EPSS (about 8 MB) are re-downloaded after 24 hours. A download is checked before
it replaces the cache; if it fails, the old cache is used and the report says so.
KEV/EPSS are loaded only when an advisory has a CVE, so a clean lockfile needs no cache
at all.

## Versions and releases

Versions follow [semver](https://semver.org/); changes are listed in
[CHANGELOG.md](CHANGELOG.md). Before 1.0.0 releases count up the last number (0.4.1,
0.4.2, ...), and any of them may change the hijack points, the report format or the
`--fail-on` policies. The changelog marks such changes **Breaking**, so pin an exact
version. The JSON report records the `version` that produced it.

To release, open a pull request that sets the version and gives the changes their
section in `CHANGELOG.md` (rename `[Unreleased]` to `[0.4.0] - <date>` and start a new
empty `[Unreleased]`):

```sh
npm version 0.4.0 --no-git-tag-version   # set the version in package.json and the lockfile
git commit -am "chore: release 0.4.0"     # merge it to main through a pull request
```

When it is merged, the Release workflow sees a version that is not on npm yet: it runs
the checks, builds, publishes with npm trusted publishing (no npm token is stored
anywhere), then tags `v0.4.0` and creates a GitHub release from the CHANGELOG section.
A push to main that leaves the version alone publishes nothing. CI fails a pull request
whose version has no CHANGELOG section.

## Development

In development, Node runs the TypeScript sources directly (type stripping), so use
only erasable syntax: no `enum`, `namespace` or constructor parameter properties.
The npm package ships JavaScript built into `dist/`, since Node does not strip types
under `node_modules`.

```sh
npm ci              # install dev dependencies (install scripts are off, see .npmrc)
node src/cli.ts scan   # run from source
npm run check       # type check, then tests
npm test            # tests only
npm run build       # compile src/ to dist/
npm run check-pack  # after a build: the package holds dist/cli.js and nothing unexpected
node --test test/lockfile/npm.test.ts                         # one test file
node --test --test-name-pattern="aliases" "test/**/*.test.ts" # tests matching a name
```

Tests use synthetic or recorded fixtures in `test/fixtures/` and make no network calls.

## License

MIT
