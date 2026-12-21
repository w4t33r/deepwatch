import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { compareVersions, isBreakingBump, nearestFix } from '../src/semver.ts';

describe('compareVersions', () => {
  it('orders by major, minor, patch numerically', () => {
    assert.equal(compareVersions('1.10.0', '1.9.9'), 1);
    assert.equal(compareVersions('0.7.29', '0.7.30'), -1);
    assert.equal(compareVersions('v2.0.0', '2.0.0'), 0);
  });

  it('follows the semver.org prerelease example order', () => {
    const order = [
      '1.0.0-alpha',
      '1.0.0-alpha.1',
      '1.0.0-alpha.beta',
      '1.0.0-beta',
      '1.0.0-beta.2',
      '1.0.0-beta.11',
      '1.0.0-rc.1',
      '1.0.0',
    ];
    for (let i = 1; i < order.length; i++) {
      assert.equal(compareVersions(order[i - 1] as string, order[i] as string), -1, order[i]);
    }
  });

  it('ignores build metadata and rejects non-semver', () => {
    assert.equal(compareVersions('1.0.0+build.5', '1.0.0'), 0);
    assert.equal(compareVersions('latest', '1.0.0'), undefined);
  });
});

describe('nearestFix', () => {
  it('picks the lowest fix above the installed version', () => {
    assert.equal(nearestFix('0.7.29', ['1.0.1', '0.8.1', '0.7.30']), '0.7.30');
    assert.equal(nearestFix('0.8.0', ['0.7.30', '0.8.1', '1.0.1']), '0.8.1');
    assert.equal(nearestFix('4.17.20', ['4.17.21']), '4.17.21');
  });

  it('returns undefined when there is no fix above', () => {
    assert.equal(nearestFix('1.0.0', []), undefined);
    assert.equal(nearestFix('2.0.0', ['1.0.1']), undefined);
  });
});

describe('isBreakingBump', () => {
  it('follows caret ranges: a major, or a minor below 1.0.0, or a patch below 0.1.0', () => {
    assert.equal(isBreakingBump('3.3.5', '3.3.6'), false);
    assert.equal(isBreakingBump('3.3.5', '3.4.0'), false);
    assert.equal(isBreakingBump('3.3.5', '4.0.0'), true);
    assert.equal(isBreakingBump('0.1.0', '0.1.1'), false);
    assert.equal(isBreakingBump('0.1.0', '0.2.0'), true);
    assert.equal(isBreakingBump('0.0.1', '0.0.2'), true);
    assert.equal(isBreakingBump('2.0.0-rc.1', '2.0.0'), false);
    assert.equal(isBreakingBump('latest', '2.0.0'), undefined);
  });
});
