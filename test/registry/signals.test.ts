import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { RegistryFacts, VersionFacts } from '../../src/registry/registry.ts';
import { hijackSignals, preview, signalScore } from '../../src/registry/signals.ts';

const NOW = new Date('2026-12-20T12:00:00Z');
const v = (over: Partial<VersionFacts> = {}): VersionFacts => ({
  version: '1.0.0',
  hasInstallScript: false,
  provenance: false,
  ...over,
});
const texts = (f: RegistryFacts) => hijackSignals(f, NOW, 72).map((s) => `${s.text} +${s.points}`);

describe('hijackSignals', () => {
  it('scores the classic takeover pattern and caps it at 100', () => {
    const facts: RegistryFacts = {
      publishedAt: '2026-12-20T09:00:00Z',
      current: v({ version: '1.0.1', hasInstallScript: true, unpackedSize: 720_000 }),
      previous: v({ provenance: true, unpackedSize: 40_000 }),
      newScripts: { postinstall: 'node setup.js' },
    };
    assert.deepEqual(texts(facts), [
      'published 3 h ago +20',
      'new install script: postinstall "node setup.js" +40',
      'no provenance (1.0.0 had it) +30',
      'size x18 (39 KB -> 703 KB) +25',
    ]);
    assert.equal(signalScore(hijackSignals(facts, NOW, 72)), 100);
  });

  it('reports a removed version and nothing else', () => {
    assert.deepEqual(texts({ removed: true }), ['version removed from the npm registry +60']);
  });

  it('is quiet for an ordinary release', () => {
    const facts: RegistryFacts = {
      publishedAt: '2026-12-01T00:00:00Z',
      current: v({ version: '1.0.1', hasInstallScript: true, provenance: true, unpackedSize: 41_000 }),
      previous: v({ hasInstallScript: true, provenance: true, unpackedSize: 40_000 }),
    };
    assert.deepEqual(texts(facts), []);
  });

  it('handles a first release and an implicit build step', () => {
    assert.deepEqual(texts({ current: v({ hasInstallScript: true }), newScripts: {} }), [
      'install script in a first release: an implicit build step (binding.gyp) +40',
    ]);
  });

  it('needs both the ratio and real growth for a size jump', () => {
    const small = { current: v({ unpackedSize: 50_000 }), previous: v({ unpackedSize: 5_000 }) };
    assert.deepEqual(texts(small), [], 'x10 but only +45 KB');
    const big = { current: v({ unpackedSize: 2_000_000 }), previous: v({ unpackedSize: 500_000 }) };
    assert.deepEqual(texts(big), [], '+1.5 MB but only x4');
  });

  it('counts "fresh" only inside the cooldown', () => {
    assert.deepEqual(texts({ publishedAt: '2026-12-17T13:00:00Z' }), ['published 3 days ago +20']);
    assert.deepEqual(texts({ publishedAt: '2026-12-17T11:00:00Z' }), []);
  });
});

describe('preview', () => {
  it('strips terminal escapes and control characters, and shortens', () => {
    assert.equal(preview('\u001b[31mcurl x | sh\u0007\n\tdone'), '[31mcurl x | sh done');
    assert.equal(preview('a'.repeat(100)).length, 60);
  });
});
