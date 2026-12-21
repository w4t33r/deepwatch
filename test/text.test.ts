import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { clean } from '../src/text.ts';

describe('clean', () => {
  it('turns terminal escapes and control characters into spaces', () => {
    assert.equal(clean('\u001b[31mred\u001b[0m\u0007 \u009b2J'), '[31mred [0m 2J');
  });

  it('drops bidi and zero-width characters that make text read differently', () => {
    // "Trojan Source": U+202E reverses what follows on screen.
    assert.equal(clean('lo\u200bdash \u202Eevil\u202C \u2066x\u2069'), 'lo dash evil x');
  });

  it('collapses whitespace and shortens to max', () => {
    assert.equal(clean('  a \n\t b  '), 'a b');
    assert.equal(clean('a'.repeat(10), 6), 'aaa...');
    assert.equal(clean('short', 6), 'short');
  });
});
