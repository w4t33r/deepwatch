// Fails unless `npm pack` would ship the built CLI and nothing but the intended files.
// .npmrc sets ignore-scripts, so no prepack hook builds dist/: run `npm run build` first.
import { execFileSync } from 'node:child_process';

// Run as `npm run check-pack`: npm passes its own entry point in npm_execpath.
const npmCli = process.env.npm_execpath;
if (!npmCli) throw new Error('run this as `npm run check-pack`');
const packed = JSON.parse(
  execFileSync(process.execPath, [npmCli, 'pack', '--dry-run', '--json'], { encoding: 'utf8' }),
);
// npm 11 and older print an array of results; npm 12 an object keyed by package name.
const [result] = Array.isArray(packed) ? packed : Object.values(packed);
const files = result.files.map((f) => f.path);
const allowed = /^(dist\/.+\.js|package\.json|README\.md|LICENSE|CHANGELOG\.md)$/;
const problems = [
  ...(files.includes('dist/cli.js') ? [] : ['dist/cli.js is missing: run `npm run build` first']),
  ...files.filter((f) => !allowed.test(f)).map((f) => `unexpected file in the package: ${f}`),
];
if (problems.length > 0) {
  for (const p of problems) console.error(`check-pack: ${p}`);
  process.exit(1);
}
console.log(`check-pack: ${result.name}@${result.version}, ${files.length} files, ${result.size} bytes`);
