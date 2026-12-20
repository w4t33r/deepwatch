import type { RegistryFacts } from './registry.ts';

/** Same shape as the vulnerability reasons in score.ts. */
export interface Signal {
  text: string;
  points: number;
}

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
    signals.push({ text: 'version removed from the npm registry', points: SIGNAL_POINTS.removed });
    return signals;
  }

  if (facts.publishedAt) {
    const ageMs = now.getTime() - Date.parse(facts.publishedAt);
    if (ageMs >= 0 && ageMs < cooldownHours * 3_600_000) {
      signals.push({ text: `published ${formatAge(ageMs)} ago`, points: SIGNAL_POINTS.fresh });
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
      text: previous ? `new install script: ${what}` : `install script in a first release: ${what}`,
      points: SIGNAL_POINTS.newInstallScript,
    });
  }

  if (previous?.provenance && !current.provenance) {
    signals.push({
      text: `no provenance (${previous.version} had it)`,
      points: SIGNAL_POINTS.provenanceDropped,
    });
  }

  const before = previous?.unpackedSize;
  const after = current.unpackedSize;
  if (before && after && after / before >= SIZE_RATIO && after - before >= SIZE_MIN_GROWTH) {
    signals.push({
      text: `size x${Math.round(after / before)} (${formatBytes(before)} -> ${formatBytes(after)})`,
      points: SIGNAL_POINTS.sizeJump,
    });
  }
  return signals;
}

export function signalScore(signals: readonly Signal[]): number {
  return Math.min(100, signals.reduce((sum, s) => sum + s.points, 0));
}

/**
 * Script text comes from whoever published the package: drop control characters (no
 * terminal escape sequences), collapse whitespace and keep it short.
 */
export function preview(text: string): string {
  const clean = text.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim();
  return clean.length > SCRIPT_PREVIEW ? `${clean.slice(0, SCRIPT_PREVIEW - 3)}...` : clean;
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
