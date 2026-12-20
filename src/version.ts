import { readFileSync } from 'node:fs';

/** The package version, from the package.json one folder up (from src/ and dist/ alike). */
export const VERSION: string = (
  JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }
).version;
