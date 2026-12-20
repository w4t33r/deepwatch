import assert from 'node:assert/strict';
import { it } from 'node:test';

import { classify, type DepGraph } from '../../src/lockfile/graph.ts';

it('derives dev and optional like npm does', () => {
  //   prod: app-dep -> shared -> leaf
  //   dev:  tool -> shared, tool -> tool-only, tool ~> tool-opt (optional edge)
  //   optional root: opt-root -> opt-child
  //   orphan: nothing points to it
  const edges: Record<string, { deps: string[]; optional: string[] }> = {
    'app-dep': { deps: ['shared'], optional: [] },
    shared: { deps: ['leaf'], optional: [] },
    tool: { deps: ['shared', 'tool-only'], optional: ['tool-opt'] },
    'opt-root': { deps: ['opt-child'], optional: [] },
  };
  const graph: DepGraph = {
    roots: { prod: ['app-dep'], dev: ['tool'], optional: ['opt-root'] },
    edges: (n) => edges[n] ?? { deps: [], optional: [] },
  };
  const nodes = ['app-dep', 'shared', 'leaf', 'tool', 'tool-only', 'tool-opt', 'opt-root', 'opt-child', 'orphan'];
  const got = Object.fromEntries(
    [...classify(graph, nodes)].map(([n, r]) => [n, `${r.dev ? 'dev' : 'prod'}${r.optional ? '+opt' : ''}`]),
  );
  assert.deepEqual(got, {
    'app-dep': 'prod',
    shared: 'prod',
    leaf: 'prod',
    tool: 'dev',
    'tool-only': 'dev',
    'tool-opt': 'dev+opt',
    'opt-root': 'prod+opt',
    'opt-child': 'prod+opt',
    orphan: 'prod',
  });
});

it('survives cycles', () => {
  const graph: DepGraph = {
    roots: { prod: ['a'], dev: [], optional: [] },
    edges: (n) => ({ deps: n === 'a' ? ['b'] : ['a'], optional: [] }),
  };
  assert.deepEqual([...classify(graph, ['a', 'b']).values()], [
    { dev: false, optional: false },
    { dev: false, optional: false },
  ]);
});
