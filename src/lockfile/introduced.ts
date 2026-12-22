import type { DepGraphData, Entry, LockfileData } from './collect.ts';

/** At most this many direct dependencies are named per package. */
export const INTRODUCED_MAX = 5;

/**
 * For each `name@version`, the project's direct dependencies (`name@version`) it is
 * reachable from; a direct dependency lists itself. Empty when the lockfile gives no
 * graph. `extraRoots` are `name@spec` pairs from package.json, for Yarn 1, whose lockfile
 * records no roots.
 */
export function introducedBy(
  data: Pick<LockfileData, 'entries' | 'graph'>,
  extraRoots: ReadonlyArray<{ name: string; spec: string }> = [],
): Map<string, string[]> {
  const out = new Map<string, Set<string>>();
  const graph = data.graph;
  if (!graph) return new Map();
  const idOf = ids(data);
  for (const root of rootsOf(graph, extraRoots)) {
    const rootId = idOf.get(root);
    if (rootId === undefined) continue;
    const seen = new Set<string>();
    const queue = [root];
    while (queue.length > 0) {
      const node = queue.pop() as string;
      if (seen.has(node)) continue;
      seen.add(node);
      const id = idOf.get(node);
      if (id !== undefined) out.set(id, (out.get(id) ?? new Set()).add(rootId));
      queue.push(...(graph.edges.get(node) ?? []));
    }
  }
  return new Map([...out].map(([id, set]) => [id, [...set].sort()]));
}

/**
 * For each of `wanted` (`name@version`), the shortest chain that brings it in: from a
 * direct dependency down to the package itself, so a direct dependency is alone in its
 * chain. A package the graph does not reach is left out. `extraRoots` as in `introducedBy`.
 */
export function shortestPaths(
  data: Pick<LockfileData, 'entries' | 'graph'>,
  wanted: Iterable<string>,
  extraRoots: ReadonlyArray<{ name: string; spec: string }> = [],
): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const missing = new Set(wanted);
  const graph = data.graph;
  if (!graph || missing.size === 0) return out;
  const idOf = ids(data);
  // Breadth first from all roots at once: the first copy reached is the closest one.
  const queue = [...rootsOf(graph, extraRoots)];
  const from = new Map<string, string | undefined>(queue.map((root) => [root, undefined]));
  for (let i = 0; i < queue.length && missing.size > 0; i++) {
    const node = queue[i] as string;
    const id = idOf.get(node);
    if (id !== undefined && missing.delete(id)) {
      const chain: string[] = [];
      for (let at: string | undefined = node; at !== undefined; at = from.get(at)) {
        const step = idOf.get(at);
        if (step !== undefined) chain.push(step);
      }
      out.set(id, chain.reverse());
    }
    for (const next of graph.edges.get(node) ?? []) {
      if (from.has(next)) continue;
      from.set(next, node);
      queue.push(next);
    }
  }
  return out;
}

/** `name@version` by the entry's path in the lockfile. */
function ids(data: { entries: readonly Entry[] }): Map<string, string> {
  return new Map(data.entries.map((e) => [e.path, `${e.name}@${e.version}`]));
}

function rootsOf(graph: DepGraphData, extraRoots: ReadonlyArray<{ name: string; spec: string }>): Set<string> {
  const roots = new Set(graph.roots);
  for (const { name, spec } of extraRoots) {
    const path = graph.bySpec?.get(`${name}@${spec}`);
    if (path !== undefined) roots.add(path);
  }
  return roots;
}
