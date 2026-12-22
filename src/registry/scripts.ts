/**
 * Install hook commands that do what a package rarely needs at install time and malware
 * usually does: fetch something and run it, run inline code that reaches out, decode a
 * payload. Only the command line in package.json is read here; the files it runs are not.
 */

export interface RiskyScript {
  /** `preinstall`, `install` or `postinstall`. */
  hook: string;
  /** The command as published. Comes from the package author: clean() it before printing. */
  command: string;
  /** What about it is risky, e.g. "pipes a download into a shell". */
  why: string;
  /** The previous version that had the very same command: nothing new, no points. */
  unchanged?: string;
}

/** What inline code (`node -e "..."`) must mention to count: plain `require('./x')` does not. */
const REACHES_OUT = /https?:|child_process|\bexec|\beval\b|new Function|Buffer\.from|base64|atob\(|process\.env|fetch\(|require\(['"](?:node:)?(?:https?|net|dns|tls)['"]\)/;

const RULES: ReadonlyArray<{ why: string; test: (command: string) => boolean }> = [
  {
    why: 'pipes a download into a shell',
    test: (c) => /\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:curl|wget)\b[^|;&]*\|\s*node\b/.test(c),
  },
  {
    // What npx fetches is not in the lockfile, so nothing pins or checks it. `only-allow`
    // is a guard for the package's own developers that many publish by mistake.
    why: 'runs a package that is not in the lockfile',
    test: (c) =>
      /\b(?:npx|bunx|pnpx)\s|\b(?:pnpm|yarn)\s+dlx\s|\bnpm\s+(?:exec|x)\s|\bbun\s+x\s/.test(c) &&
      !/\s--no(?:-install)?\s|\bonly-allow\b|\bnode-gyp\b/.test(c),
  },
  {
    why: 'installs packages that are not in the lockfile',
    test: (c) => /\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\s+(?:-\S+\s+)*[@\w]/.test(c),
  },
  { why: 'downloads a file', test: (c) => /\b(?:curl|wget|Invoke-WebRequest|iwr)\b/i.test(c) },
  { why: 'runs PowerShell', test: (c) => /\b(?:powershell|pwsh)(?:\.exe)?\b/i.test(c) },
  { why: 'opens a raw TCP connection', test: (c) => /\/dev\/tcp\//.test(c) },
  { why: 'decodes an encoded payload', test: (c) => /\bbase64\s+(?:-d|--decode)\b|\bcertutil\b.*-decode/i.test(c) },
  { why: 'evaluates code from a string', test: (c) => /(?:^|[;&|\s])eval\s/.test(c) },
  {
    why: 'runs inline code that reaches out',
    test: (c) => {
      const m = /\bnode\s+(?:-e|--eval|-p|--print)\s+(.+)$/s.exec(c);
      return m !== null && REACHES_OUT.test(m[1] as string);
    },
  },
];

/** The install hooks whose command matches a rule; the first rule that matches gives `why`. */
export function riskyScripts(hooks: Readonly<Record<string, string>>): RiskyScript[] {
  const out: RiskyScript[] = [];
  for (const [hook, command] of Object.entries(hooks)) {
    const rule = RULES.find((r) => r.test(command));
    if (rule) out.push({ hook, command, why: rule.why });
  }
  return out;
}
