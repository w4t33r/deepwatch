import assert from 'node:assert/strict';
import { it } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { mapLimit } from '../src/pool.ts';

it('mapLimit keeps input order and never exceeds the limit', async () => {
  let active = 0;
  let peak = 0;
  const out = await mapLimit([30, 10, 20, 5, 15], 2, async (ms, i) => {
    peak = Math.max(peak, ++active);
    await sleep(ms);
    active--;
    return i;
  });
  assert.deepEqual(out, [0, 1, 2, 3, 4]);
  assert.equal(peak, 2);
});

it('mapLimit handles an empty list', async () => {
  assert.deepEqual(await mapLimit([], 4, async () => 1), []);
});
