import { ServiceError } from '../errors.ts';

export interface KevEntry {
  cve: string;
  /** YYYY-MM-DD the CVE entered the catalog. */
  dateAdded: string;
  /** YYYY-MM-DD deadline for US federal agencies. */
  dueDate?: string;
  /** CISA's `knownRansomwareCampaignUse` is "Known". "Unknown" means not known, not "no". */
  knownRansomware: boolean;
  name?: string;
}

export interface KevCatalog {
  version: string;
  /** ISO timestamp of the catalog release. */
  released: string;
  entries: Map<string, KevEntry>;
}

const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Parse CISA's KEV catalog JSON (known_exploited_vulnerabilities.json).
 * A malformed single record is skipped so one bad row cannot break every CI run;
 * a catalog with no valid record at all is an error.
 */
export function parseKev(text: string): KevCatalog {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (err) {
    throw new ServiceError(`KEV catalog is not valid JSON: ${(err as Error).message}`);
  }
  if (!isObject(doc) || !Array.isArray(doc['vulnerabilities'])) {
    throw new ServiceError('KEV catalog: missing "vulnerabilities" array');
  }

  const entries = new Map<string, KevEntry>();
  for (const v of doc['vulnerabilities']) {
    if (!isObject(v)) continue;
    const cve = v['cveID'];
    const dateAdded = v['dateAdded'];
    if (typeof cve !== 'string' || !CVE_ID.test(cve)) continue;
    if (typeof dateAdded !== 'string' || !DATE.test(dateAdded)) continue;
    const entry: KevEntry = {
      cve,
      dateAdded,
      knownRansomware: v['knownRansomwareCampaignUse'] === 'Known',
    };
    if (typeof v['dueDate'] === 'string' && DATE.test(v['dueDate'])) entry.dueDate = v['dueDate'];
    if (typeof v['vulnerabilityName'] === 'string') entry.name = v['vulnerabilityName'];
    entries.set(cve, entry);
  }
  if (entries.size === 0) throw new ServiceError('KEV catalog: no valid records');

  return {
    version: typeof doc['catalogVersion'] === 'string' ? doc['catalogVersion'] : 'unknown',
    released: typeof doc['dateReleased'] === 'string' ? doc['dateReleased'] : 'unknown',
    entries,
  };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
