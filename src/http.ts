import { setTimeout as sleep } from 'node:timers/promises';

import { ServiceError } from './errors.ts';

export type FetchFn = typeof fetch;

export interface HttpOptions {
  /** Injected in tests to serve recorded responses. */
  fetch?: FetchFn;
  timeoutMs?: number;
  /** Total attempts, first one included. */
  attempts?: number;
  /** Delay before the second attempt; doubles each time. */
  backoffMs?: number;
}

/**
 * Fetch JSON with a per-attempt timeout. Retries network errors, 429 and 5xx;
 * other statuses fail at once. Every failure becomes a ServiceError.
 */
export async function fetchJson(
  url: string,
  init: RequestInit = {},
  opts: HttpOptions = {},
): Promise<unknown> {
  const doFetch = opts.fetch ?? fetch;
  const attempts = opts.attempts ?? 3;
  const backoffMs = opts.backoffMs ?? 500;
  const headers = new Headers(init.headers);
  headers.set('accept', 'application/json');

  let lastError = '';
  for (let attempt = 1; attempt <= attempts; attempt++) {
    if (attempt > 1) await sleep(backoffMs * 2 ** (attempt - 2));
    let res: Response;
    try {
      res = await doFetch(url, {
        ...init,
        headers,
        signal: AbortSignal.timeout(opts.timeoutMs ?? 30_000),
      });
    } catch (err) {
      lastError = (err as Error).message;
      continue;
    }
    if (res.ok) {
      try {
        return await res.json();
      } catch (err) {
        throw new ServiceError(`${url}: response is not valid JSON: ${(err as Error).message}`);
      }
    }
    lastError = `HTTP ${res.status}`;
    if (res.status !== 429 && res.status < 500) break;
  }
  throw new ServiceError(`${url}: ${lastError}`);
}
