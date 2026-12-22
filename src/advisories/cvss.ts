import { MACRO_SCORES } from './cvss4-scores.ts';

/** A CVSS score and what it was computed from. */
export interface Cvss {
  /** 0..10, one decimal. */
  score: number;
  version: '3.0' | '3.1' | '4.0';
  vector: string;
}

type Metrics = ReadonlyMap<string, string>;

/** Metrics that every vector must have, with their values. */
const BASE_3: Readonly<Record<string, string>> = {
  AV: 'NALP', AC: 'LH', PR: 'NLH', UI: 'NR', S: 'UC', C: 'HLN', I: 'HLN', A: 'HLN',
};
const BASE_4: Readonly<Record<string, string>> = {
  AV: 'NALP', AC: 'LH', AT: 'NP', PR: 'NLH', UI: 'NPA',
  VC: 'HLN', VI: 'HLN', VA: 'HLN', SC: 'HLN', SI: 'HLN', SA: 'HLN',
};

/** The newest CVSS version among an advisory's vectors, scored; undefined when there is none to read. */
export function bestCvss(vectors: readonly string[]): Cvss | undefined {
  return vectors
    .map(cvssOf)
    .filter((c): c is Cvss => c !== undefined)
    .sort((a, b) => Number(b.version) - Number(a.version) || b.score - a.score)[0];
}

/**
 * The score of one vector: the base score, and for 4.0 with its threat metric (`E`), which
 * is part of the score there. The environmental metrics describe one organization's systems
 * and are ignored. A vector that is not valid gives undefined: no data, never a guess.
 */
export function cvssOf(vector: string): Cvss | undefined {
  const [prefix, ...parts] = vector.replace(/\/$/, '').split('/');
  const version = prefix === 'CVSS:3.0' ? '3.0' : prefix === 'CVSS:3.1' ? '3.1' : prefix === 'CVSS:4.0' ? '4.0' : undefined;
  if (version === undefined) return undefined;
  const metrics = new Map<string, string>();
  for (const part of parts) {
    const [name = '', value = '', ...rest] = part.split(':');
    if (rest.length > 0 || value === '' || metrics.has(name)) return undefined;
    metrics.set(name, value);
  }
  for (const [name, values] of Object.entries(version === '4.0' ? BASE_4 : BASE_3)) {
    const value = metrics.get(name);
    if (value?.length !== 1 || !values.includes(value)) return undefined;
  }
  if (version !== '4.0') return { score: baseScore3(metrics), version, vector };
  const threat = metrics.get('E') ?? 'X';
  if (!['X', 'A', 'P', 'U'].includes(threat)) return undefined;
  return { score: score4(metrics, threat), version, vector };
}

const IMPACT_3: Readonly<Record<string, number>> = { H: 0.56, L: 0.22, N: 0 };
const REACH_3: Readonly<Record<string, number>> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };

/** https://www.first.org/cvss/v3.1/specification-document, 7.1 (3.0 has the same formula). */
function baseScore3(m: Metrics): number {
  const at = (name: string, weights: Readonly<Record<string, number>>) => weights[m.get(name) as string] as number;
  const changed = m.get('S') === 'C';
  const iss = 1 - (1 - at('C', IMPACT_3)) * (1 - at('I', IMPACT_3)) * (1 - at('A', IMPACT_3));
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const privileges = at('PR', changed ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 });
  const exploitability = 8.22 * at('AV', REACH_3) * at('AC', { L: 0.77, H: 0.44 }) * privileges * at('UI', { N: 0.85, R: 0.62 });
  return roundUp(Math.min((changed ? 1.08 : 1) * (impact + exploitability), 10));
}

/** Up to one decimal, as Appendix A of the 3.1 specification does it: 4.02 is 4.1, 4.000002 is 4.0. */
function roundUp(value: number): number {
  const n = Math.round(value * 100_000);
  return n % 10_000 === 0 ? n / 100_000 : (Math.floor(n / 10_000) + 1) / 10;
}

/** How far each value is from the most severe one, in steps. */
const STEPS_4: Readonly<Record<string, string>> = {
  AV: 'NALP', PR: 'NLH', UI: 'NPA', AC: 'LH', AT: 'NP',
  VC: 'HLN', VI: 'HLN', VA: 'HLN', SC: 'HLN', SI: 'HLN', SA: 'HLN',
};

/** One group of metrics (an "equivalence class" of the specification) of a vector. */
interface Group {
  /** The most severe vectors of its level, as `metric:value` pairs. */
  worst: ReadonlyArray<Readonly<Record<string, string>>>;
  /** Steps from the most severe vector of the level to the next level. */
  depth: number;
  /** MacroVectors one level less severe in this group; those that do not exist are left out. */
  lower: string[];
}

/**
 * https://www.first.org/cvss/v4.0/specification-document, 8.2: the vector belongs to a
 * MacroVector with a known score, and the distance to its most severe vector lowers that
 * score towards the next MacroVector. Without environmental metrics the security
 * requirements are all high, and no impact on a subsequent system is above high.
 */
function score4(m: Metrics, threat: string): number {
  const is = (name: string, value: string) => m.get(name) === value;
  const any = (value: string, ...names: string[]) => names.some((n) => is(n, value));
  if (['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every((n) => is(n, 'N'))) return 0;

  const open = [is('AV', 'N'), is('PR', 'N'), is('UI', 'N')];
  const eq1 = open.every(Boolean) ? 0 : open.some(Boolean) && !is('AV', 'P') ? 1 : 2;
  const eq2 = is('AC', 'L') && is('AT', 'N') ? 0 : 1;
  const eq3 = is('VC', 'H') && is('VI', 'H') ? 0 : any('H', 'VC', 'VI', 'VA') ? 1 : 2;
  const eq4 = any('H', 'SC', 'SI', 'SA') ? 1 : 2;
  const eq5 = threat === 'U' ? 2 : threat === 'P' ? 1 : 0;
  const eq6 = eq3 === 2 ? 1 : 0;
  const macro = (a: number, b: number, c: number, d: number, e: number, f: number) => `${a}${b}${c}${d}${e}${f}`;

  const groups: Group[] = [
    {
      worst: [
        [{ AV: 'N', PR: 'N', UI: 'N' }],
        [{ AV: 'A', PR: 'N', UI: 'N' }, { AV: 'N', PR: 'L', UI: 'N' }, { AV: 'N', PR: 'N', UI: 'P' }],
        [{ AV: 'P', PR: 'N', UI: 'N' }, { AV: 'A', PR: 'L', UI: 'P' }],
      ][eq1] as Group['worst'],
      depth: [1, 4, 5][eq1] as number,
      lower: [macro(eq1 + 1, eq2, eq3, eq4, eq5, eq6)],
    },
    {
      worst: eq2 === 0 ? [{ AC: 'L', AT: 'N' }] : [{ AC: 'H', AT: 'N' }, { AC: 'L', AT: 'P' }],
      depth: eq2 === 0 ? 1 : 2,
      lower: [macro(eq1, eq2 + 1, eq3, eq4, eq5, eq6)],
    },
    // Groups 3 and 6 are scored together.
    {
      worst: [
        [{ VC: 'H', VI: 'H', VA: 'H' }],
        [{ VC: 'L', VI: 'H', VA: 'H' }, { VC: 'H', VI: 'L', VA: 'H' }],
        [{ VC: 'L', VI: 'L', VA: 'L' }],
      ][eq3] as Group['worst'],
      depth: [7, 8, 10][eq3] as number,
      lower: [
        [macro(eq1, eq2, 0, eq4, eq5, 1), macro(eq1, eq2, 1, eq4, eq5, 0)],
        [macro(eq1, eq2, 1, eq4, eq5, 1)],
        [],
      ][eq3] as string[],
    },
    {
      worst: eq4 === 1 ? [{ SC: 'H', SI: 'H', SA: 'H' }] : [{ SC: 'L', SI: 'L', SA: 'L' }],
      depth: eq4 === 1 ? 5 : 4,
      lower: [macro(eq1, eq2, eq3, eq4 + 1, eq5, eq6)],
    },
    // The threat metric has one value per level, so it is never away from the worst one.
    { worst: [{}], depth: 1, lower: [macro(eq1, eq2, eq3, eq4, eq5 + 1, eq6)] },
  ];

  const top = MACRO_SCORES[macro(eq1, eq2, eq3, eq4, eq5, eq6)] as number;
  const drops: number[] = [];
  for (const { worst, depth, lower } of groups) {
    const next = lower.map((key) => MACRO_SCORES[key]).filter((s) => s !== undefined);
    if (next.length === 0) continue;
    drops.push((top - Math.max(...next)) * (distance(m, worst) / depth));
  }
  const mean = drops.length === 0 ? 0 : drops.reduce((sum, d) => sum + d, 0) / drops.length;
  // The small addition keeps a half (5.65) from being rounded down by a floating point error.
  return Math.round((Math.min(10, Math.max(0, top - mean)) + 1e-6) * 10) / 10;
}

/** Steps to the first of the `worst` vectors that is at least as severe in every metric. */
function distance(m: Metrics, worst: Group['worst']): number {
  for (const vector of worst) {
    const steps = Object.entries(vector).map(([name, value]) => {
      const order = STEPS_4[name] as string;
      return order.indexOf(m.get(name) as string) - order.indexOf(value);
    });
    if (steps.every((s) => s >= 0)) return steps.reduce((sum, s) => sum + s, 0);
  }
  return 0;
}
