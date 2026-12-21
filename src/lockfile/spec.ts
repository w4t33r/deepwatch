/**
 * Split `name@spec` where the name may be scoped: `@s/n@1.0.0` -> { @s/n, 1.0.0 },
 * `is-number@https://x` -> { is-number, https://x }. Undefined when there is no spec.
 */
export function splitNameSpec(text: string): { name: string; spec: string } | undefined {
  const at = text.indexOf('@', text.startsWith('@') ? 1 : 0);
  if (at <= 0) return undefined;
  const name = text.slice(0, at);
  const spec = text.slice(at + 1);
  if (spec === '' || (name.startsWith('@') && !name.includes('/'))) return undefined;
  return { name, spec };
}

/**
 * The real package behind a dependency spec: `npm:ms@2.0.0` (an alias) -> ms; anything
 * else keeps the given name, including Yarn 2+'s `npm:^4.3.4`, which is only a range.
 */
export function realName(name: string, spec: string): string {
  if (!spec.startsWith('npm:')) return name;
  const rest = spec.slice(4);
  if (rest === '' || /^[\d^~<>=*v]/.test(rest)) return name;
  return splitNameSpec(rest)?.name ?? rest;
}

/** git, GitHub shorthand or a git URL. */
export function isGitSpec(spec: string): boolean {
  return /^(git\+|git:|github:|gitlab:|bitbucket:|ssh:\/\/git@)/.test(spec) || /\.git(#|$)/.test(spec);
}
