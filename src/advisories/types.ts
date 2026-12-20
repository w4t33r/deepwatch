/** GitHub advisory severity level (OSV `database_specific.severity`). */
export type GhsaSeverity = 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';

/** An advisory reduced to the fields deepwatch scores on. */
export interface Advisory {
  id: string;
  aliases: string[];
  /** CVE ids among the id and aliases; KEV and EPSS are looked up by these. */
  cves: string[];
  summary?: string;
  published?: string;
  modified?: string;
  /** GHSA level when the source is GitHub. Absent means "no data", not "low". */
  severity?: GhsaSeverity;
  /** CVSS vectors as given, e.g. `CVSS:3.1/AV:N/...`. No score is computed yet. */
  cvss: string[];
  cwes: string[];
  /** A MAL- advisory, or one tagged CWE-506 (embedded malicious code). */
  malicious: boolean;
  /** npm packages this advisory affects, with the versions that fix it. */
  npm: Array<{ name: string; fixed: string[] }>;
}
