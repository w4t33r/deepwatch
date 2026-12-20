import { ServiceError } from '../errors.ts';

export interface EpssScore {
  /** Probability of exploitation activity in the next 30 days, 0..1. */
  epss: number;
  /** Share of all scored CVEs with a lower score, 0..1. */
  percentile: number;
}

export interface EpssTable {
  /** YYYY-MM-DD the scores are for. */
  scoreDate: string;
  modelVersion?: string;
  /** Total rows in the file, kept or not. */
  rows: number;
  /** Only the CVEs asked for (all of them when no filter was given). */
  scores: Map<string, EpssScore>;
}

const HEADER = 'cve,epss,percentile';

/**
 * Parse the daily EPSS bulk CSV:
 *
 *   #model_version:v2026.06.15,score_date:2026-12-20T12:00:21Z
 *   cve,epss,percentile
 *   CVE-1999-0001,0.04753,0.92316
 *
 * `wanted` keeps memory small: the file has ~430k rows, a scan needs a few dozen.
 */
export function parseEpssCsv(text: string, wanted?: ReadonlySet<string>): EpssTable {
  let pos = 0;
  const nextLine = (): string | undefined => {
    if (pos >= text.length) return undefined;
    let end = text.indexOf('\n', pos);
    if (end === -1) end = text.length;
    const line = text.slice(pos, end).replace(/\r$/, '');
    pos = end + 1;
    return line;
  };

  const meta = nextLine() ?? '';
  const fields = new Map(
    meta
      .replace(/^#/, '')
      .split(',')
      .map((kv) => {
        const at = kv.indexOf(':');
        return [kv.slice(0, at), kv.slice(at + 1)] as const;
      }),
  );
  const scoreDate = fields.get('score_date')?.slice(0, 10) ?? '';
  if (!meta.startsWith('#') || !/^\d{4}-\d{2}-\d{2}$/.test(scoreDate)) {
    throw new ServiceError('EPSS CSV: first line has no score_date');
  }
  if (nextLine() !== HEADER) throw new ServiceError(`EPSS CSV: header is not "${HEADER}"`);

  const scores = new Map<string, EpssScore>();
  let rows = 0;
  for (let line = nextLine(); line !== undefined; line = nextLine()) {
    if (line === '') continue;
    rows++;
    const c1 = line.indexOf(',');
    const cve = line.slice(0, c1);
    if (wanted && !wanted.has(cve)) continue;
    const c2 = line.indexOf(',', c1 + 1);
    const epss = Number(line.slice(c1 + 1, c2));
    const percentile = Number(line.slice(c2 + 1));
    if (c1 < 1 || c2 < 0 || !inUnit(epss) || !inUnit(percentile)) {
      throw new ServiceError(`EPSS CSV: bad row "${line}"`);
    }
    scores.set(cve, { epss, percentile });
  }
  if (rows === 0) throw new ServiceError('EPSS CSV: no rows');

  const table: EpssTable = { scoreDate, rows, scores };
  const model = fields.get('model_version');
  if (model) table.modelVersion = model;
  return table;
}

function inUnit(n: number): boolean {
  return Number.isFinite(n) && n >= 0 && n <= 1;
}
