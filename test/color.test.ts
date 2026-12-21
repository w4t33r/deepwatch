import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { paint, useColor } from '../src/color.ts';

describe('useColor', () => {
  it('colors a terminal unless NO_COLOR is set or the terminal is dumb', () => {
    assert.equal(useColor({}, true), true);
    assert.equal(useColor({}, false), false);
    assert.equal(useColor({ NO_COLOR: '1' }, true), false);
    assert.equal(useColor({ NO_COLOR: '' }, true), true, 'an empty NO_COLOR does not count');
    assert.equal(useColor({ TERM: 'dumb' }, true), false);
  });

  it('lets FORCE_COLOR decide when it is set', () => {
    assert.equal(useColor({ FORCE_COLOR: '1' }, false), true);
    assert.equal(useColor({ FORCE_COLOR: '' }, false), true);
    assert.equal(useColor({ FORCE_COLOR: '1', NO_COLOR: '1' }, false), true);
    assert.equal(useColor({ FORCE_COLOR: '0' }, true), false);
    assert.equal(useColor({ FORCE_COLOR: 'false' }, true), false);
  });
});

describe('paint', () => {
  it('wraps text in ANSI codes, or leaves it alone', () => {
    assert.equal(paint(true).red('x'), '\u001b[31mx\u001b[39m');
    assert.equal(paint(true).bold('x'), '\u001b[1mx\u001b[22m');
    assert.equal(paint(false).red('x'), 'x');
  });
});
