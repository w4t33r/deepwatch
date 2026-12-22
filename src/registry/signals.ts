import { isBreakingBump } from '../semver.ts';
import { clean } from '../text.ts';
import type { Signal } from '../types.ts';
import type { RegistryFacts } from './registry.ts';

export const SIGNAL_POINTS = {
  removed: 60,
  newInstallScript: 40,
  riskyInstallScript: 30,
  provenanceDropped: 30,
  provenanceSourceChanged: 30,
  newPublisher: 25,
  newDependency: 25,
  sizeJump: 25,
  fresh: 20,
  dormantRevived: 20,
  publishBurst: 15,
} as const;

/** A release after this many days without one counts as a revival. */
const DORMANT_DAYS = 365;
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
  }

  if (facts.newPublisher) {
    signals.push({
      code: 'new-publisher',
      text: 'first release by this npm account',
      points: SIGNAL_POINTS.newPublisher,
    });
  }

  // A takeover adds a dependency to a patch or minor release (event-stream 3.3.6 added
  // flatmap-stream); a breaking release adding one is ordinary.
  // The version right before counts too: 2.0.1 may add one a day after 2.0.0, when the
  // comparison is with 1.9.0.
  for (const before of [previous, facts.skipped]) {
    if (!before || isBreakingBump(before.version, current.version) !== false) continue;
    const added = (current.dependencies ?? []).filter((d) => !before.dependencies?.includes(d));
    if (added.length === 0) continue;
    const more = added.length - NAMES_SHOWN;
    const names = added.slice(0, NAMES_SHOWN).map((d) => clean(d, 40)).join(', ');
    signals.push({
      code: 'new-dependency',
      text: `new dependency since ${before.version}: ${names}${more > 0 ? ` and ${more} more` : ''}`,
      points: SIGNAL_POINTS.newDependency,
    });
    break;
  }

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

  if (facts.burst !== undefined && facts.burst >= BURST_MIN) {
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

/** Script text comes from whoever published the package: make it safe to print, and short. */
export function preview(text: string): string {
  return clean(text, SCRIPT_PREVIEW);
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
