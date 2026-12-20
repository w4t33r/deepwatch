/** The dependency graph of a lockfile that does not mark dev/optional per package. */
export interface DepGraph {
  /** Direct dependencies of the project(s), as node ids. */
  roots: { prod: string[]; dev: string[]; optional: string[] };
  /** Edges of one node: required and optional dependencies, as node ids. */
  edges: (node: string) => { deps: string[]; optional: string[] };
}

export interface Reach {
  /** Reachable only through devDependencies. */
  dev: boolean;
  /** Every path to it goes through an optional dependency. */
  optional: boolean;
}

/**
 * Derive npm-style flags by walking the graph from the roots:
 * - dev: not reachable from the prod or optional roots;
 * - optional: not reachable from the prod or dev roots through required edges alone.
 * A node reached from nowhere is reported as prod and required, the conservative answer.
 */
export function classify(graph: DepGraph, nodes: Iterable<string>): Map<string, Reach> {
  const { prod, dev, optional } = graph.roots;
  const shipped = walk([...prod, ...optional], graph, true);
  const required = walk([...prod, ...dev], graph, false);
  const all = walk([...prod, ...optional, ...dev], graph, true);
  const out = new Map<string, Reach>();
  for (const node of nodes) {
    out.set(
      node,
      all.has(node)
        ? { dev: !shipped.has(node), optional: !required.has(node) }
        : { dev: false, optional: false },
    );
  }
  return out;
}

function walk(start: readonly string[], graph: DepGraph, followOptional: boolean): Set<string> {
  const seen = new Set<string>();
  const queue = [...start];
  while (queue.length > 0) {
    const node = queue.pop() as string;
    if (seen.has(node)) continue;
    seen.add(node);
    const { deps, optional } = graph.edges(node);
    queue.push(...deps);
    if (followOptional) queue.push(...optional);
  }
  return seen;
}
