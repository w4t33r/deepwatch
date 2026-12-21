/** Just enough semver for ordering npm versions: precedence per semver.org section 11. */

interface Parsed {
  core: [number, number, number];
  pre: string[];
}

const SEMVER = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

function parse(version: string): Parsed | undefined {
  const m = SEMVER.exec(version.trim());
  if (!m) return undefined;
  return {
    core: [Number(m[1]), Number(m[2]), Number(m[3])],
    pre: m[4] === undefined ? [] : m[4].split('.'),
  };
}

/** Negative, zero or positive like a sort comparator; undefined if either is not semver. */
export function compareVersions(a: string, b: string): number | undefined {
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return undefined;
  for (let i = 0; i < 3; i++) {
    const d = (pa.core[i] as number) - (pb.core[i] as number);
    if (d !== 0) return Math.sign(d);
  }
  // A release ranks above its prereleases.
  if (pa.pre.length === 0 || pb.pre.length === 0) {
    return Math.sign(pb.pre.length - pa.pre.length);
  }
  for (let i = 0; i < Math.max(pa.pre.length, pb.pre.length); i++) {
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^\d+$/.test(x);
    const ny = /^\d+$/.test(y);
    if (nx && ny) {
      const d = Number(x) - Number(y);
      if (d !== 0) return Math.sign(d);
    } else if (nx !== ny) {
      return nx ? -1 : 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

/**
 * Whether `from` -> `to` is a breaking bump under caret ranges: a new major, or below
 * 1.0.0 a new minor (0.x) or patch (0.0.x). Prerelease tags do not count. Undefined if
 * either is not semver.
 */
export function isBreakingBump(from: string, to: string): boolean | undefined {
  const a = parse(from);
  const b = parse(to);
  if (!a || !b) return undefined;
  const [major, minor, patch] = a.core;
  if (major !== b.core[0]) return true;
  if (major === 0 && minor !== b.core[1]) return true;
  return major === 0 && minor === 0 && patch !== b.core[2];
}

/**
 * The lowest fixed version above `installed`: the upgrade that closes the advisory with
 * the smallest jump. Advisories list one fix per release line (0.7.30, 0.8.1, 1.0.1).
 */
export function nearestFix(installed: string, fixed: readonly string[]): string | undefined {
  let best: string | undefined;
  for (const f of fixed) {
    if ((compareVersions(f, installed) ?? 0) <= 0) continue;
    if (best === undefined || (compareVersions(f, best) ?? 0) < 0) best = f;
  }
  return best;
}
