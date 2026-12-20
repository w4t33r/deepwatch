import type { FetchFn } from '../../src/http.ts';

export interface Call {
  url: string;
  method: string;
  body: unknown;
  /** The request's accept header, if any. */
  accept?: string;
}

/** `body` is sent as JSON, `raw` as text, `bytes` as is. */
export type Reply =
  | {
      status?: number;
      body?: unknown;
      raw?: string;
      bytes?: Uint8Array;
      headers?: Record<string, string>;
    }
  | Error;

/**
 * A fetch stand-in for offline tests. `handler` gets each request and returns the reply;
 * an Error reply simulates a network failure. Every call is recorded in `calls`.
 */
export function fakeFetch(handler: (call: Call) => Reply): { fetch: FetchFn; calls: Call[] } {
  const calls: Call[] = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const text = typeof init?.body === 'string' ? init.body : undefined;
    const call: Call = {
      url: String(input),
      method: init?.method ?? 'GET',
      body: text === undefined ? undefined : JSON.parse(text),
    };
    const accept = new Headers(init?.headers).get('accept');
    if (accept !== null) call.accept = accept;
    calls.push(call);
    const reply = handler(call);
    if (reply instanceof Error) throw reply;
    const status = reply.status ?? 200;
    // Null-body statuses (204, 304) must not carry a body, or Response throws.
    const payload = [204, 304].includes(status)
      ? null
      : (reply.bytes ?? reply.raw ?? JSON.stringify(reply.body ?? {}));
    return new Response(payload as BodyInit | null, { status, headers: reply.headers ?? {} });
  }) as FetchFn;
  return { fetch, calls };
}
