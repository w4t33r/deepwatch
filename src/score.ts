import { fixedVersions } from './advisories/osv.ts';
import type { Advisory, GhsaSeverity } from './advisories/types.ts';
import { InputError } from './errors.ts';
import type { Intel } from './intel/cache.ts';
import { enrichCve, type CveIntel } from './intel/enrich.ts';
import { compareVersions, nearestFix } from './semver.ts';
import type { LockedPackage, Signal } from './types.ts';

/** One line of "why": what was seen and how many points it added (negative: removed). */
export interface Reason {
  text: string;
  points: number;
}

export interface ScoredAdvisory {
  id: string;
  summary?: string;
  severity?: GhsaSeverity;
  cves: string[];
  malicious: boolean;
  /** Lowest version above the installed one that fixes this advisory. */
  fix?: string;
  /** Strongest KEV/EPSS signal among the advisory's CVEs. */
  kev?: CveIntel['kev'];
  epss?: CveIntel['epss'];
  epssDelta30d?: number;
  score: number;
  reasons: Reason[];
}

/** One advisory or signal of a finding that the allowlist accepts. */
export interface Allowed {
  /** Advisory id or signal code. */
  id: string;
  reason: string;
  /** The last day it holds, `YYYY-MM-DD`. */
  expires: string;
  /** For a signal about a lockfile URL. */
  url?: string;
}

export interface Finding {
  name: string;
  version: string;
  dev: boolean;
  paths: string[];
  /** max(highest advisory score, hijack score); 0..100. */
  score: number;
  /** Reasons of the highest-scoring advisory; empty without advisories. */
  reasons: Reason[];
  /** Lockfile problems and registry hijack signals (new install script, fresh release, ...). */
  signals: Signal[];
  /** Sum of the signal points, capped at 100. */
  hijackScore: number;
  malicious: boolean;
  kev: boolean;
  /** One version that fixes every advisory, if each has a fix. */
  fix?: string;
  /** The version before this one on the registry, when the registry check compared them. */
  previous?: string;
  /** 1-based line in the lockfile, best effort: the URL a lockfile signal is about, or the entry. */
  line?: number;
  /**
   * The project's direct dependencies (`name@version`) this package comes in through, at
   * most 5; a direct dependency lists itself. Absent when the lockfile gives no graph.
   */
  introducedBy?: string[];
  /** How many direct dependencies it comes in through, all of them. */
  introducedByCount?: number;
  /**
   * For a failing finding, the shortest chain that brings it in: `name@version` from a
   * direct dependency down to this package.
   */
  introducedPath?: string[];
  /** What the allowlist accepts: `score` still counts it, `failing` does not. */
  allowed?: Allowed[];
  failing: boolean;
  advisories: ScoredAdvisory[];
}

export type FailOn = 'none' | 'malware' | 'kev' | 'suspect' | number;

/** Hijack score at which `--fail-on suspect` fails: two strong signals, or a removal. */
export const SUSPECT_THRESHOLD = 50;

/** `--fail-on`: none | malware | kev | suspect | a score from 1 to 100. */
export function parseFailOn(value: string): FailOn {
  if (value === 'none' || value === 'malware' || value === 'kev' || value === 'suspect') return value;
  if (/^\d+$/.test(value)) {
    const n = Number(value);
    if (n >= 1 && n <= 100) return n;
  }
  throw new InputError(
    `--fail-on must be none, malware, kev, suspect or a score 1-100, got "${value}"`,
  );
}

export function isFailing(
  f: Pick<Finding, 'malicious' | 'kev' | 'score' | 'hijackScore'>,
  failOn: FailOn,
): boolean {
  if (failOn === 'none') return false;
  if (failOn === 'malware') return f.malicious;
  if (failOn === 'kev') return f.malicious || f.kev;
  if (failOn === 'suspect') return f.malicious || f.kev || f.hijackScore >= SUSPECT_THRESHOLD;
  return f.score >= failOn;
}

const SEVERITY_POINTS: Record<GhsaSeverity, number> = {
  CRITICAL: 20,
  HIGH: 15,
  MODERATE: 8,
  LOW: 3,
};
const KEV_POINTS = 50;
const RANSOMWARE_POINTS = 10;
const EPSS_MAX_POINTS = 30;
const EPSS_RISING_DELTA = 0.05;
const EPSS_RISING_POINTS = 5;

/**
 * Score one advisory for one installed package. Every point comes with a reason.
 *
 * Malware is 100 regardless of anything else, dev-only included: `npm ci` installs dev
 * dependencies in CI and runs their scripts there. A KEV vulnerability keeps all its
 * points in a dev-only package too: it is exploited in the wild, and dev tools run on
 * developer machines and CI runners (a dev server RCE is a dev-time risk). Other
 * vulnerabilities in a dev-only package lose half their points, since they do not ship
 * to production.
 */
export function scoreAdvisory(
  adv: Advisory,
  pkg: Pick<LockedPackage, 'name' | 'version' | 'dev'>,
  intel: Intel | undefined,
): ScoredAdvisory {
  const out: ScoredAdvisory = {
    id: adv.id,
    cves: adv.cves,
    malicious: adv.malicious,
    score: 0,
    reasons: [],
  };
  if (adv.summary !== undefined) out.summary = adv.summary;
  if (adv.severity !== undefined) out.severity = adv.severity;
  const fix = nearestFix(pkg.version, fixedVersions(adv, pkg.name));
  if (fix !== undefined) out.fix = fix;

  if (adv.malicious) {
    out.score = 100;
    out.reasons.push({ text: `malware (${adv.id})`, points: 100 });
    return out;
  }

  const signals = intel ? adv.cves.map((cve) => enrichCve(cve, intel)) : [];
  const kev = signals.find((s) => s.kev?.knownRansomware)?.kev ?? signals.find((s) => s.kev)?.kev;
  const epss = signals
    .filter((s) => s.epss !== undefined)
    .sort((a, b) => (b.epss?.epss ?? 0) - (a.epss?.epss ?? 0))[0];

  const reasons: Reason[] = [];
  if (kev) {
    out.kev = kev;
    reasons.push({ text: `in CISA KEV since ${kev.dateAdded}`, points: KEV_POINTS });
    if (kev.knownRansomware) {
      reasons.push({ text: 'used in ransomware campaigns', points: RANSOMWARE_POINTS });
    }
  }
  if (epss?.epss) {
    out.epss = epss.epss;
    const top = Math.max(0.1, (1 - epss.epss.percentile) * 100);
    reasons.push({
      text: `EPSS ${epss.epss.epss.toFixed(2)} (top ${formatPercent(top)})`,
      points: Math.round(epss.epss.epss * EPSS_MAX_POINTS),
    });
    if (epss.epssDelta30d !== undefined) {
      out.epssDelta30d = epss.epssDelta30d;
      if (epss.epssDelta30d >= EPSS_RISING_DELTA) {
        reasons.push({
          text: `EPSS +${epss.epssDelta30d.toFixed(2)} in 30 days`,
          points: EPSS_RISING_POINTS,
        });
      }
    }
  } else {
    const text =
      adv.cves.length === 0 ? 'no CVE: no KEV/EPSS data' : intel ? 'no EPSS score' : 'no KEV/EPSS data';
    reasons.push({ text, points: 0 });
  }
  if (adv.severity) {
    reasons.push({ text: adv.severity, points: SEVERITY_POINTS[adv.severity] });
  } else {
    reasons.push({ text: 'no severity data', points: 0 });
  }

  let score = reasons.reduce((sum, r) => sum + r.points, 0);
  if (pkg.dev && kev) {
    reasons.push({ text: 'dev-only, no discount: exploited in the wild', points: 0 });
  } else if (pkg.dev && score > 0) {
    const cut = Math.ceil(score / 2);
    reasons.push({ text: 'dev-only dependency', points: -cut });
    score -= cut;
  }
  out.score = Math.min(100, Math.max(0, score));
  out.reasons = reasons;
  return out;
}

/**
 * Score every package that has advisories or signals; highest score first.
 * `signals` maps `name@version` to its lockfile and registry signals.
 */
export function buildFindings(
  pkgs: readonly LockedPackage[],
  byPackage: ReadonlyMap<string, readonly string[]>,
  advisories: ReadonlyMap<string, Advisory>,
  intel: Intel | undefined,
  failOn: FailOn,
  signals: ReadonlyMap<string, readonly Signal[]> = new Map(),
): Finding[] {
  const findings: Finding[] = [];
  for (const pkg of pkgs) {
    const id = `${pkg.name}@${pkg.version}`;
    const scored = (byPackage.get(id) ?? [])
      .map((advId) => advisories.get(advId))
      .filter((a): a is Advisory => a !== undefined)
      .map((a) => scoreAdvisory(a, pkg, intel))
      .sort((a, b) => b.score - a.score || compare(a.id, b.id));
    const pkgSignals = [...(signals.get(id) ?? [])];
    if (scored.length === 0 && pkgSignals.length === 0) continue;

    const finding: Finding = {
      name: pkg.name,
      version: pkg.version,
      dev: pkg.dev,
      paths: pkg.paths,
      ...totals(scored, pkgSignals),
      failing: false,
    };
    finding.failing = isFailing(finding, failOn);
    findings.push(finding);
  }
  return findings.sort(
    (a, b) => b.score - a.score || compare(a.name, b.name) || compare(a.version, b.version),
  );
}

/** The part of a finding that follows from its advisories (highest score first) and signals. */
function totals(
  advisories: ScoredAdvisory[],
  signals: Signal[],
): Pick<Finding, 'score' | 'reasons' | 'signals' | 'hijackScore' | 'malicious' | 'kev' | 'fix' | 'advisories'> {
  const hijackScore = Math.min(100, signals.reduce((sum, s) => sum + s.points, 0));
  const fix = advisories.length > 0 ? fixForAll(advisories) : undefined;
  return {
    score: Math.max(advisories[0]?.score ?? 0, hijackScore),
    reasons: advisories[0]?.reasons ?? [],
    signals,
    hijackScore,
    malicious: advisories.some((a) => a.malicious),
    kev: advisories.some((a) => a.kev !== undefined),
    ...(fix !== undefined && { fix }),
    advisories,
  };
}

/** The finding without what the allowlist accepts: what the verdict and the advice are about. */
export function remaining(f: Finding): Finding {
  const { allowed, fix: _, ...rest } = f;
  if (!allowed) return f;
  const kept = (id: string, url?: string) => !allowed.some((a) => a.id === id && a.url === url);
  return {
    ...rest,
    ...totals(f.advisories.filter((a) => kept(a.id)), f.signals.filter((s) => kept(s.code, s.url))),
  };
}

/** The highest of the per-advisory fixes, if every advisory has one (malware never does). */
function fixForAll(scored: readonly ScoredAdvisory[]): string | undefined {
  let best: string | undefined;
  for (const a of scored) {
    if (a.fix === undefined) return undefined;
    if (best === undefined || (compareVersions(a.fix, best) ?? 0) > 0) best = a.fix;
  }
  return best;
}

function formatPercent(p: number): string {
  return p >= 10 ? `${Math.round(p)}%` : `${Number(p.toPrecision(2))}%`;
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
