import { setTimeout as sleep } from 'node:timers/promises';

import { NotJsonError, ServiceError } from './errors.ts';

export type FetchFn = typeof fetch;

export interface HttpOptions {
  /** Injected in tests to serve recorded responses. */
  fetch?: FetchFn;
  /** Per attempt, body download included. */
  timeoutMs?: number;
  /** Total attempts, first one included. */
  attempts?: number;
  /** Delay before the second attempt; doubles each time. */
  backoffMs?: number;
}

/** The longest wait a server can ask for with Retry-After. */
const MAX_RETRY_AFTER_MS = 30_000;

/**
 * Fetch and read the body with a per-attempt timeout. Retries network errors, a body cut
 * off while it is read included, 429 and 5xx (after `Retry-After`, if the server sends
 * one); other statuses fail at once. Every failure becomes a ServiceError; an HTTP failure
 * carries its status. `read` throws a ServiceError or TooLargeError for a body it refuses:
 * that is an answer, and is not retried.
 */
async function fetchBody<T>(
  url: string,
  init: RequestInit,
  opts: HttpOptions,
  read: (res: Response) => Promise<T>,
  accept: (status: number) => boolean = (status) => status >= 200 && status < 300,
): Promise<T> {
  const doFetch = opts.fetch ?? fetch;
  const attempts = opts.attempts ?? 3;
  const backoffMs = opts.backoffMs ?? 500;

  let lastError = '';
  let lastStatus: number | undefined;
  let retryAfterMs = 0;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    if (attempt > 1) await sleep(Math.max(backoffMs * 2 ** (attempt - 2), retryAfterMs));
    retryAfterMs = 0;
    try {
      const res = await doFetch(url, { ...init, signal: AbortSignal.timeout(opts.timeoutMs ?? 30_000) });
      if (accept(res.status)) return await read(res);
      lastError = `HTTP ${res.status}`;
      lastStatus = res.status;
      retryAfterMs = retryAfter(res.headers.get('retry-after'));
      // Not read: let go of the connection.
      await res.body?.cancel().catch(() => {});
      if (res.status !== 429 && res.status < 500) break;
    } catch (err) {
      if (err instanceof ServiceError || err instanceof TooLargeError) throw err;
      lastError = (err as Error).message;
      lastStatus = undefined;
    }
  }
  throw new ServiceError(`${url}: ${lastError}`, lastStatus);
}

/** `Retry-After` in seconds or as a date, in milliseconds from now; 0 without a usable one. */
export function retryAfter(header: string | null, now: number = Date.now()): number {
  if (header === null) return 0;
  const ms = /^\d+$/.test(header.trim()) ? Number(header) * 1000 : Date.parse(header) - now;
  return Number.isNaN(ms) ? 0 : Math.min(Math.max(ms, 0), MAX_RETRY_AFTER_MS);
}

/**
 * Fetch a JSON document. A body that is not JSON is a ServiceError. Sends
 * `accept: application/json` unless the caller set its own accept header.
 */
export function fetchJson(
  url: string,
  init: RequestInit = {},
  opts: HttpOptions = {},
): Promise<unknown> {
  const headers = new Headers(init.headers);
  if (!headers.has('accept')) headers.set('accept', 'application/json');
  return fetchBody(url, { ...init, headers }, opts, async (res) => {
    const text = await res.text();
    try {
      return JSON.parse(text) as unknown;
    } catch (err) {
      throw new NotJsonError(`${url}: response is not valid JSON: ${(err as Error).message}`);
    }
  });
}

/** A download refused for its size: not retried, and not a service failure. */
export class TooLargeError extends Error {
  override name = 'TooLargeError';
}

/**
 * Fetch a file as raw bytes (e.g. a .csv.gz). With `maxBytes`, a body that announces or
 * turns out to be larger is cut off with a TooLargeError instead of read into memory.
 */
export function fetchBytes(url: string, opts: HttpOptions = {}, maxBytes?: number): Promise<Uint8Array> {
  return fetchBody(url, {}, opts, async (res) => {
    if (maxBytes !== undefined) {
      const announced = Number(res.headers.get('content-length'));
      if (announced > maxBytes) {
        await res.body?.cancel();
        throw new TooLargeError(`${url}: ${announced} bytes, more than ${maxBytes}`);
      }
    }
    if (maxBytes === undefined || !res.body) return new Uint8Array(await res.arrayBuffer());
    const chunks: Uint8Array[] = [];
    let total = 0;
    for await (const chunk of res.body) {
      total += chunk.length;
      if (total > maxBytes) throw new TooLargeError(`${url}: more than ${maxBytes} bytes`);
      chunks.push(chunk);
    }
    return new Uint8Array(Buffer.concat(chunks));
  });
}

export interface HeadResult {
  status: number;
  /** The Last-Modified header as ISO, if present and valid. */
  lastModified?: string;
}

/**
 * HEAD request that reports any final status below 500 (404 and 401 included) instead of
 * failing; 429, 5xx and network errors are retried, then become a ServiceError.
 */
export function fetchHead(url: string, opts: HttpOptions = {}): Promise<HeadResult> {
  return fetchBody(
    url,
    { method: 'HEAD' },
    opts,
    async (res) => {
      const header = res.headers.get('last-modified');
      const at = header === null ? NaN : Date.parse(header);
      return Number.isNaN(at)
        ? { status: res.status }
        : { status: res.status, lastModified: new Date(at).toISOString() };
    },
    (status) => status < 500 && status !== 429,
  );
}
