import { binSignal } from '../lockfile/bin.ts';
import { isBreakingBump } from '../semver.ts';
import { clean } from '../text.ts';
import type { Signal } from '../types.ts';
import type { ProvenanceSource, RegistryFacts } from './registry.ts';

export const SIGNAL_POINTS = {
  removed: 60,
  newInstallScript: 40,
  riskyInstallScript: 30,
  provenanceDropped: 30,
  provenanceSourceChanged: 30,
  trustedPublisherDropped: 30,
  remoteDependency: 40,
  newPackage: 15,
  newPublisher: 25,
  newDependency: 25,
  sizeJump: 25,
  fresh: 20,
  dormantRevived: 20,
  publishBurst: 15,
} as const;

/** A release after this many days without one counts as a revival. */
const DORMANT_DAYS = 365;
/** A package whose first version is younger than this is new. */
const NEW_PACKAGE_DAYS = 30;
/** Other release versions within 24 hours that make a burst. */
const BURST_MIN = 2;

/** A size jump counts from this ratio and this many added bytes. */
const SIZE_RATIO = 5;
const SIZE_MIN_GROWTH = 100_000;
const SCRIPT_PREVIEW = 60;
/** New dependencies named in the text; the rest are counted. */
const NAMES_SHOWN = 3;

/**
 * Hijack signals for one installed version, judged against the previous version.
 * Each signal is something a takeover tends to change and a normal release rarely does.
 * No discount for dev dependencies: CI installs them and runs their scripts.
 */
export function hijackSignals(facts: RegistryFacts, now: Date, cooldownHours: number): Signal[] {
  const signals: Signal[] = [];
  if (facts.removed) {
    signals.push({
      code: 'removed',
      text: 'version removed from the npm registry',
      points: SIGNAL_POINTS.removed,
    });
    return signals;
  }

  if (facts.publishedAt) {
    const ageMs = now.getTime() - Date.parse(facts.publishedAt);
    if (ageMs >= 0 && ageMs < cooldownHours * 3_600_000) {
      signals.push({ code: 'fresh', text: `published ${formatAge(ageMs)} ago`, points: SIGNAL_POINTS.fresh });
    }
  }

  const { current, previous } = facts;
  if (!current) return [...signals, ...laterSignals(facts)];

  if (current.hasInstallScript && !previous?.hasInstallScript) {
    const hooks = Object.entries(facts.newScripts ?? {});
    const what =
      hooks.length === 0
        ? 'an implicit build step (binding.gyp)'
        : hooks.map(([hook, cmd]) => `${hook} "${preview(cmd)}"`).join(', ');
    signals.push({
      code: 'new-install-script',
      text: previous ? `new install script: ${what}` : `install script in a first release: ${what}`,
      points: SIGNAL_POINTS.newInstallScript,
    });
  }

  if (previous?.provenance && !current.provenance) {
    signals.push({
      code: 'provenance-dropped',
      text: `no provenance (${previous.version} had it)`,
      points: SIGNAL_POINTS.provenanceDropped,
    });
  } else if (previous && facts.leftTrustedPublisher) {
    // Not both: without CI there is no provenance either.
    signals.push({
      code: 'trusted-publisher-dropped',
      text: `published with a personal token (CI published ${previous.version})`,
      points: SIGNAL_POINTS.trustedPublisherDropped,
    });
  }

  const builtFrom = current.provenanceSource;
  const before = previous?.provenanceSource;
  if (
    previous &&
    builtFrom &&
    before &&
    (builtFrom.repository !== before.repository || builtFrom.workflow !== before.workflow)
  ) {
    signals.push({
      code: 'provenance-source-changed',
      text: `built from ${source(builtFrom)}; ${previous.version} came from ${source(before)}`,
      points: SIGNAL_POINTS.provenanceSourceChanged,
    });
  } else if (previous && builtFrom && before) {
    const odd = oddBuild(builtFrom, current.version, before, previous.version);
    if (odd !== undefined) {
      signals.push({
        code: 'provenance-source-changed',
        text: `built ${odd} of ${source(builtFrom)}; ${previous.version} was not`,
        points: SIGNAL_POINTS.provenanceSourceChanged,
      });
    }
  }

  if (facts.newPublisher) {
    signals.push({
      code: 'new-publisher',
      text: 'first release by this npm account',
      points: SIGNAL_POINTS.newPublisher,
    });
  }

  // The registry never sees such code, and npm runs its `prepare` script (@tanstack, May 2026).
  const remote = previous
    ? (current.remoteDependencies ?? []).filter((d) => !previous.remoteDependencies?.includes(d))
    : [];
  if (previous && remote.length > 0) {
    signals.push({
      code: 'remote-dependency',
      text: `new dependency from git or a URL since ${previous.version}: ${named(remote)}`,
      points: SIGNAL_POINTS.remoteDependency,
    });
  }

  // A takeover adds a dependency to a patch or minor release (event-stream 3.3.6 added
  // flatmap-stream); a breaking release adding one is ordinary.
  // The version right before counts too: 2.0.1 may add one a day after 2.0.0, when the
  // comparison is with 1.9.0.
  for (const before of [previous, facts.skipped]) {
    if (!before || isBreakingBump(before.version, current.version) !== false) continue;
    const added = (current.dependencies ?? []).filter((d) => !before.dependencies?.includes(d) && !remote.includes(d));
    if (added.length === 0) continue;
    signals.push({
      code: 'new-dependency',
      text: `new dependency since ${before.version}: ${named(added)}`,
      points: SIGNAL_POINTS.newDependency,
    });
    break;
  }

  const bin = binSignal(current.shadows ?? []);
  if (bin) signals.push(bin);

  const sizeBefore = previous?.unpackedSize;
  const size = current.unpackedSize;
  if (sizeBefore && size && size / sizeBefore >= SIZE_RATIO && size - sizeBefore >= SIZE_MIN_GROWTH) {
    signals.push({
      code: 'size-jump',
      text: `size x${Math.round(size / sizeBefore)} (${formatBytes(sizeBefore)} -> ${formatBytes(size)})`,
      points: SIGNAL_POINTS.sizeJump,
    });
  }
  return [...signals, ...laterSignals(facts)];
}

/** Signals added in 0.3.0, after the earlier ones so their order in reports stays. */
function laterSignals(facts: RegistryFacts): Signal[] {
  const signals: Signal[] = [];
  if (facts.dormantDays !== undefined && facts.dormantDays > DORMANT_DAYS) {
    signals.push({
      code: 'dormant-revived',
      text: `first release in ${formatDays(facts.dormantDays)}`,
      points: SIGNAL_POINTS.dormantRevived,
    });
  }

  // Attackers register the package they are about to add as a dependency, sometimes with a
  // clean first version (easy-day-js, June 2026). A new package also publishes often.
  if (facts.packageDays !== undefined && facts.packageDays < NEW_PACKAGE_DAYS) {
    signals.push({
      code: 'new-package',
      text:
        facts.packageDays === 0
          ? 'the package itself is new: first published the same day'
          : `the package itself is new: first published ${facts.packageDays} day${facts.packageDays === 1 ? '' : 's'} earlier`,
      points: SIGNAL_POINTS.newPackage,
    });
  } else if (facts.burst !== undefined && facts.burst >= BURST_MIN) {
    signals.push({
      code: 'publish-burst',
      text: `${facts.burst} other versions published within 24 h`,
      points: SIGNAL_POINTS.publishBurst,
    });
  }

  // A risky command the previous version had too is shown, but adds nothing: it is not
  // what changed, and counting it would fail every fresh release of such a package.
  const risky = facts.riskyScripts ?? [];
  if (risky.length > 0) {
    const describe = (r: (typeof risky)[number]) =>
      `${clean(r.hook, 20)} "${preview(r.command)}" (${r.why}${r.unchanged ? `, unchanged since ${clean(r.unchanged, 40)}` : ''})`;
    signals.push({
      code: 'risky-install-script',
      text: `install script ${risky.map(describe).join(', ')}`,
      points: risky.some((r) => r.unchanged === undefined) ? SIGNAL_POINTS.riskyInstallScript : 0,
    });
  }

  return signals;
}

export function signalScore(signals: readonly Signal[]): number {
  return Math.min(100, signals.reduce((sum, s) => sum + s.points, 0));
}

function named(names: readonly string[]): string {
  const more = names.length - NAMES_SHOWN;
  return `${names.slice(0, NAMES_SHOWN).map((d) => clean(d, 40)).join(', ')}${more > 0 ? ` and ${more} more` : ''}`;
}

/** Script text comes from whoever published the package: make it safe to print, and short. */
export function preview(text: string): string {
  return clean(text, SCRIPT_PREVIEW);
}

/** Events that somebody without write access to the repository can cause. */
const OUTSIDER_EVENTS = /^(?:pull_request_target|issue_comment|issues|discussion|discussion_comment|fork|watch)$/;
const RELEASE_BRANCH =
  /^(?:main|master|trunk|develop|dev|default|next|latest|stable|canary|beta|alpha|rc|v?\d+(?:\.(?:\d+|x))*)$|release|maint|hotfix|backport|changeset|publish|deploy/i;

/**
 * What is unusual about where a build ran, when the previous one was ordinary: started by
 * an event that outsiders can cause, or from a branch that is no release branch, as in
 * takeovers that push a short-lived branch and get valid provenance for it. Maintenance
 * branches are common (`7.x`, `sdk-58`): a name with the version's major number is one.
 */
function oddBuild(now: ProvenanceSource, version: string, before: ProvenanceSource, previous: string): string | undefined {
  const outsider = (s: ProvenanceSource) => s.event !== undefined && OUTSIDER_EVENTS.test(s.event);
  if (outsider(now) && !outsider(before)) return `on ${clean(now.event as string, 40)}, which outsiders can trigger,`;
  if (now.ref === undefined || before.ref === undefined || now.ref === before.ref) return undefined;
  const odd = (ref: string, v: string) => {
    if (!ref.startsWith('refs/heads/')) return false;
    const branch = ref.slice('refs/heads/'.length);
    return !RELEASE_BRANCH.test(branch) && !branch.split(/\D+/).includes(v.split('.')[0] as string);
  };
  return odd(now.ref, version) && !odd(before.ref, previous)
    ? `from branch ${clean(now.ref.slice('refs/heads/'.length), 60)}`
    : undefined;
}

function source(s: { repository: string; workflow: string }): string {
  return `${clean(s.repository, 60)} (${clean(s.workflow, 60)})`;
}

function formatAge(ms: number): string {
  const hours = ms / 3_600_000;
  if (hours < 1) return `${Math.max(1, Math.round(ms / 60_000))} min`;
  if (hours < 48) return `${Math.round(hours)} h`;
  return `${Math.round(hours / 24)} days`;
}

function formatDays(days: number): string {
  return days >= 730 ? `${Math.floor(days / 365)} years` : `${Math.round(days / 30)} months`;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
