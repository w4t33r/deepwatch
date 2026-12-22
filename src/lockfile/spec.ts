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
  // Only an alias has a second `@`; without one, a range or a bare name.
  const alias = splitNameSpec(rest);
  if (alias) return alias.name;
  return rest === '' || /^(?:[\d^~<>=*]|v\d)/.test(rest) ? name : rest;
}

/**
 * A dependency spec that fetches code from outside the registry: a URL, git, or GitHub's
 * `owner/repo`. npm runs the `prepare` script of a git dependency, whatever install
 * scripts the registry shows.
 */
export function isRemoteSpec(spec: string): boolean {
  return isGitSpec(spec) || /^https?:\/\//i.test(spec) || /^[\w-][\w.-]*\/[\w.-]+(?:#.*)?$/.test(spec);
}

/** git, GitHub shorthand or a git URL. */
export function isGitSpec(spec: string): boolean {
  return /^(git\+|git:|github:|gitlab:|bitbucket:|ssh:\/\/git@)/.test(spec) || /\.git(#|$)/.test(spec);
}

/**
 * The repository a git spec or URL points to, as `host/owner/repo`, whatever its form:
 * `owner/repo`, `github:owner/repo#v1`, `git+ssh://git@github.com/owner/repo.git#sha`,
 * `git@github.com:owner/repo.git`, or an archive URL of GitHub, GitLab or Bitbucket.
 * Undefined for what cannot be one.
 */
export function repoKey(spec: string): string | undefined {
  const text = spec.trim().replace(/^git\+/, '').replace(/#.*$/, '');
  const hosted = /^(?:(github|gitlab|bitbucket):)?([\w.-]+(?:\/[\w.-]+)+)$/.exec(text);
  const scp = /^(?:ssh:\/\/)?(?:[\w.-]+@)([\w.-]+):(?!\d+\/)(.+)$/.exec(text);
  let host: string;
  let path: string;
  if (hosted && !text.startsWith('.')) {
    host = { github: 'github.com', gitlab: 'gitlab.com', bitbucket: 'bitbucket.org' }[hosted[1] ?? 'github'] as string;
    path = hosted[2] as string;
  } else if (scp) {
    [host, path] = [scp[1] as string, scp[2] as string];
  } else {
    let url: URL;
    try {
      url = new URL(text);
    } catch {
      return undefined;
    }
    if (!/^(?:https?|ssh|git|file):$/.test(url.protocol)) return undefined;
    host = url.host.replace(/^(?:www|codeload)\.(?=github\.com$)/, '');
    path = url.pathname;
  }
  // GitLab's archive API names the project as one encoded segment.
  const api = /^\/?api\/v4\/projects\/([^/]+)\//.exec(path);
  if (api) path = (api[1] as string).replace(/%2f/gi, '/');
  path = path.replace(/^\/+|\/+$/g, '').replace(/\/-\/.*$/, '');
  // On these hosts whatever follows owner/repo is an archive path.
  if (host === 'github.com' || host === 'bitbucket.org') path = path.split('/').slice(0, 2).join('/');
  return `${host}/${path.replace(/\.git$/, '')}`.toLowerCase();
}

/** A tarball on disk: `file:../pkgs/a.tgz` -> `pkgs/a.tgz`; undefined for a folder or anything else. */
export function tarballPath(spec: string): string | undefined {
  const path = spec.replace(/^file:/, '').replace(/#.*$/, '').replace(/^(?:\.{0,2}\/)+/, '');
  if (/^[a-z][a-z0-9+.-]*:/i.test(path) || !/\.(?:tgz|tar\.gz|tar)$/i.test(path)) return undefined;
  return path;
}

/** A spec the registry answers: a version, range or tag, or an `npm:` alias. */
export function isRegistrySpec(spec: string): boolean {
  return spec.startsWith('npm:') || (!/[:/]/.test(spec) && tarballPath(spec) === undefined);
}
