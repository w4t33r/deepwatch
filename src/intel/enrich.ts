import type { Intel } from './cache.ts';
import type { EpssScore } from './epss.ts';
import type { KevEntry } from './kev.ts';

export interface CveIntel {
  cve: string;
  /** Present only if CISA lists the CVE as exploited in the wild. */
  kev?: KevEntry;
  /** Absent means EPSS has no score for this CVE ("no data"), not a score of zero. */
  epss?: EpssScore;
  /** EPSS now minus EPSS ~30 days ago; absent when either side is missing. */
  epssDelta30d?: number;
}

export function enrichCve(cve: string, intel: Intel): CveIntel {
  const out: CveIntel = { cve };
  const kev = intel.kev.entries.get(cve);
  if (kev) out.kev = kev;
  const now = intel.epss.scores.get(cve);
  if (now) {
    out.epss = now;
    const past = intel.epssPast?.scores.get(cve);
    if (past) out.epssDelta30d = Math.round((now.epss - past.epss) * 1e5) / 1e5;
  }
  return out;
}
