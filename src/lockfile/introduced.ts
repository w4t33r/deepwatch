import type { LockfileData } from './collect.ts';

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
  const idOf = new Map(data.entries.map((e) => [e.path, `${e.name}@${e.version}`]));
  const roots = new Set(graph.roots);
  for (const { name, spec } of extraRoots) {
    const path = graph.bySpec?.get(`${name}@${spec}`);
    if (path !== undefined) roots.add(path);
  }

  for (const root of roots) {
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
