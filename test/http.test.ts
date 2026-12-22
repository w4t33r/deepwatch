import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { ServiceError } from '../src/errors.ts';
import { fetchBytes, fetchHead, fetchJson, retryAfter, TooLargeError, type FetchFn } from '../src/http.ts';
import { fakeFetch, type Reply } from './helpers/fake-fetch.ts';

const sequence = (...replies: Reply[]) => {
  let i = 0;
  return fakeFetch(() => replies[Math.min(i++, replies.length - 1)] as Reply);
};

describe('fetchJson', () => {
  it('retries 5xx, 429 and network errors, then succeeds', async () => {
    const { fetch, calls } = sequence(
      { status: 503 },
      { status: 429 },
      new TypeError('fetch failed'),
      { body: { ok: true } },
    );
    const res = await fetchJson('https://x.test/a', {}, { fetch, attempts: 4, backoffMs: 0 });
    assert.deepEqual(res, { ok: true });
    assert.equal(calls.length, 4);
  });

  it('does not retry other 4xx', async () => {
    const { fetch, calls } = sequence({ status: 404 });
    await assert.rejects(
      fetchJson('https://x.test/a', {}, { fetch, attempts: 3, backoffMs: 0 }),
      (err: Error) => err instanceof ServiceError && err.message.includes('HTTP 404'),
    );
    assert.equal(calls.length, 1);
  });

  it('gives up after the last attempt', async () => {
    const { fetch, calls } = sequence({ status: 500 });
    await assert.rejects(
      fetchJson('https://x.test/a', {}, { fetch, attempts: 2, backoffMs: 0 }),
      ServiceError,
    );
    assert.equal(calls.length, 2);
  });

  it('turns a non-JSON body into ServiceError', async () => {
    const { fetch } = sequence({ raw: '<html>' });
    await assert.rejects(fetchJson('https://x.test/a', {}, { fetch }), ServiceError);
  });

  it('puts the HTTP status on the ServiceError', async () => {
    const { fetch } = sequence({ status: 404 });
    await assert.rejects(
      fetchJson('https://x.test/a', {}, { fetch, attempts: 1 }),
      (err: Error) => err instanceof ServiceError && err.status === 404,
    );
  });
});

describe('a body cut off while it is read', () => {
  /** Sends the first bytes of the body, then loses the connection, `cuts` times; then sends it whole. */
  function cutOff(cuts: number, text: string) {
    const seen = { calls: 0 };
    const fetch = (async () => {
      if (seen.calls++ >= cuts) return new Response(text);
      let sent = false;
      return new Response(
        new ReadableStream({
          pull(controller) {
            if (sent) return controller.error(new TypeError('terminated'));
            sent = true;
            controller.enqueue(new TextEncoder().encode(text.slice(0, 3)));
          },
        }),
      );
    }) as FetchFn;
    return { fetch, seen };
  }

  it('is retried', async () => {
    const json = cutOff(1, '{"ok":true}');
    assert.deepEqual(await fetchJson('https://x.test/a', {}, { fetch: json.fetch, attempts: 2, backoffMs: 0 }), { ok: true });
    for (const maxBytes of [undefined, 100]) {
      const bytes = cutOff(1, 'abcdef');
      const body = await fetchBytes('https://x.test/a', { fetch: bytes.fetch, attempts: 2, backoffMs: 0 }, maxBytes);
      assert.equal(new TextDecoder().decode(body), 'abcdef');
      assert.equal(bytes.seen.calls, 2);
    }
  });

  it('is a ServiceError after the last attempt', async () => {
    const { fetch, seen } = cutOff(9, '{"ok":true}');
    await assert.rejects(fetchJson('https://x.test/a', {}, { fetch, attempts: 3, backoffMs: 0 }), (err: Error) =>
      err instanceof ServiceError && err.message.includes('terminated'));
    assert.equal(seen.calls, 3);
  });
});

describe('an answer that is refused', () => {
  it('is not asked for again', async () => {
    const html = sequence({ raw: '<html>' });
    await assert.rejects(fetchJson('https://x.test/a', {}, { fetch: html.fetch, attempts: 3, backoffMs: 0 }), ServiceError);
    assert.equal(html.calls.length, 1);
    const large = sequence({ bytes: new Uint8Array(11) });
    await assert.rejects(fetchBytes('https://x.test/a', { fetch: large.fetch, attempts: 3, backoffMs: 0 }, 10), TooLargeError);
    assert.equal(large.calls.length, 1);
  });
});

describe('Retry-After', () => {
  it('is read as seconds or a date, up to 30 seconds', () => {
    const now = Date.parse('2026-12-20T12:00:00Z');
    assert.equal(retryAfter('5', now), 5000);
    assert.equal(retryAfter('Sun, 20 Dec 2026 12:00:07 GMT', now), 7000);
    assert.equal(retryAfter('86400', now), 30_000);
    for (const none of [null, '', 'soon', '-5', 'Sun, 20 Dec 2026 11:00:00 GMT']) assert.equal(retryAfter(none, now), 0, String(none));
  });

  it('delays the next attempt', async () => {
    const { fetch } = sequence({ status: 429, headers: { 'retry-after': '1' } }, { body: {} });
    const start = performance.now();
    await fetchJson('https://x.test/a', {}, { fetch, attempts: 2, backoffMs: 0 });
    assert.ok(performance.now() - start >= 950);
  });
});

describe('fetchHead', () => {
  it('returns 2xx and 4xx statuses with Last-Modified as ISO', async () => {
    const { fetch, calls } = sequence(
      { headers: { 'last-modified': 'Wed, 21 Oct 2026 05:35:58 GMT' } },
      { status: 404 },
    );
    assert.deepEqual(await fetchHead('https://x.test/a.tgz', { fetch }), {
      status: 200,
      lastModified: '2026-10-21T05:35:58.000Z',
    });
    assert.deepEqual(await fetchHead('https://x.test/b.tgz', { fetch }), { status: 404 });
    assert.equal(calls[0]?.method, 'HEAD');
  });

  it('retries 5xx and then fails with ServiceError', async () => {
    const { fetch, calls } = sequence({ status: 503 });
    await assert.rejects(
      fetchHead('https://x.test/a.tgz', { fetch, attempts: 2, backoffMs: 0 }),
      ServiceError,
    );
    assert.equal(calls.length, 2);
  });
});

describe('fetchBytes', () => {
  it('returns the body as bytes', async () => {
    const { fetch } = sequence({ bytes: new Uint8Array([0x1f, 0x8b, 0x08]) });
    assert.deepEqual(
      await fetchBytes('https://x.test/f.gz', { fetch }),
      new Uint8Array([0x1f, 0x8b, 0x08]),
    );
  });

  it('retries like fetchJson', async () => {
    const { fetch, calls } = sequence({ status: 502 }, { bytes: new Uint8Array([1]) });
    await fetchBytes('https://x.test/f.gz', { fetch, attempts: 2, backoffMs: 0 });
    assert.equal(calls.length, 2);
  });
});
