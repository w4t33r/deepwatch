import { clean } from '../text.ts';
import type { Signal } from '../types.ts';
import type { RegistryFacts } from './registry.ts';

export const SIGNAL_POINTS = {
  removed: 60,
  newInstallScript: 40,
  provenanceDropped: 30,
  sizeJump: 25,
  fresh: 20,
} as const;

/** A size jump counts from this ratio and this many added bytes. */
const SIZE_RATIO = 5;
const SIZE_MIN_GROWTH = 100_000;
const SCRIPT_PREVIEW = 60;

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
  if (!current) return signals;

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

  const before = previous?.unpackedSize;
  const after = current.unpackedSize;
  if (before && after && after / before >= SIZE_RATIO && after - before >= SIZE_MIN_GROWTH) {
    signals.push({
      code: 'size-jump',
      text: `size x${Math.round(after / before)} (${formatBytes(before)} -> ${formatBytes(after)})`,
      points: SIGNAL_POINTS.sizeJump,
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

function formatAge(ms: number): string {
  const hours = ms / 3_600_000;
  if (hours < 1) return `${Math.max(1, Math.round(ms / 60_000))} min`;
  if (hours < 48) return `${Math.round(hours)} h`;
  return `${Math.round(hours / 24)} days`;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
