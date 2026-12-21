import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { checkConfusion, fromPrivateRegistry } from '../../src/registry/confusion.ts';
import type { LockedPackage } from '../../src/types.ts';
import { fakeFetch, type Call, type Reply } from '../helpers/fake-fetch.ts';

const NPM = 'https://registry.npmjs.org';
const ART = 'https://artifactory.example/api/npm/npm';

const pkg = (name: string, version: string, resolved?: string): LockedPackage => ({
  name,
  version,
  source: 'registry',
  paths: [`node_modules/${name}`],
  dev: false,
  optional: false,
  hasInstallScript: false,
  ...(resolved !== undefined && { resolved }),
});
const fromArt = (name: string, version: string) =>
  pkg(name, version, `${ART}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`);

/** npmjs knows lodash@4.17.21, corp-utils (latest 99.0.0) and @acme/ui@1.0.0, nothing else. */
function npmjs(override: (c: Call) => Reply | undefined = () => undefined) {
  return fakeFetch((call) => {
    const special = override(call);
    if (special) return special;
    if (call.method === 'HEAD') {
      return call.url === `${NPM}/lodash/-/lodash-4.17.21.tgz` || call.url === `${NPM}/@acme/ui/-/ui-1.0.0.tgz`
        ? { status: 200 }
        : { status: 404 };
    }
    if (call.url === `${NPM}/corp-utils`) return { body: { 'dist-tags': { latest: '99.0.0' } } };
    if (call.url === `${NPM}/@acme%2Fui`) return { body: { 'dist-tags': { latest: '1.0.0' } } };
    return { status: 404 };
  });
}

const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});
async function run(pkgs: LockedPackage[], net = npmjs(), privateScopes: string[] = [], cacheDir?: string) {
  const dir = cacheDir ?? (await mkdtemp(join(tmpdir(), 'deepwatch-conf-')));
  dirs.push(dir);
  return checkConfusion(pkgs, { cacheDir: dir, privateScopes, http: { fetch: net.fetch, attempts: 1, backoffMs: 0 } });
}
const texts = (r: Awaited<ReturnType<typeof run>>) =>
  [...r.signals].map(([id, list]) => `${id}: ${list.map((s) => `${s.text} +${s.points}`).join('; ')}`);

describe('checkConfusion', () => {
  it('lets a proxy mirror public packages, and remembers it', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-conf-'));
    const first = npmjs();
    const r = await run([fromArt('lodash', '4.17.21')], first, [], dir);
    assert.deepEqual(texts(r), []);
    assert.deepEqual(r.warnings, []);
    const again = npmjs();
    await run([fromArt('lodash', '4.17.21')], again, [], dir);
    assert.equal(again.calls.length, 0, 'a mirror is cached');
  });

  it('flags an internal name that someone published on npmjs, higher than ours', async () => {
    const r = await run([fromArt('corp-utils', '1.2.0')]);
    assert.deepEqual(texts(r), [
      'corp-utils@1.2.0: from artifactory.example, but npmjs has a public package of this name (latest 99.0.0): an install without the private registry setting takes the public one +40',
    ]);
  });

  it('warns about unscoped internal names nobody owns on npmjs', async () => {
    const r = await run([fromArt('corp-db', '3.0.0'), fromArt('@acme/secret', '1.0.0')]);
    assert.deepEqual(texts(r), []);
    assert.match(r.warnings.join('\n'), /1 package\(s\) from a private registry have names nobody owns on npmjs.*: corp-db$/);
  });

  it('flags the same version on npmjs for a scope the .npmrc sends to the private registry', async () => {
    assert.deepEqual(texts(await run([fromArt('@acme/ui', '1.0.0')])), [], 'scope not configured: a mirror');
    assert.match(texts(await run([fromArt('@acme/ui', '1.0.0')], npmjs(), ['@acme']))[0] ?? '', /@acme is sent to artifactory\.example, but npmjs has this very version too/);
  });

  it('asks nothing for npmjs, yarnpkg or lockfiles that name no registry', async () => {
    const net = npmjs();
    const pkgs = [
      pkg('a', '1.0.0', `${NPM}/a/-/a-1.0.0.tgz`),
      pkg('b', '1.0.0', 'https://registry.yarnpkg.com/b/-/b-1.0.0.tgz#abc'),
      pkg('c', '1.0.0'),
    ];
    assert.equal(pkgs.filter(fromPrivateRegistry).length, 0);
    await run(pkgs, net);
    assert.equal(net.calls.length, 0);
  });
});
