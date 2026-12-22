#!/usr/bin/env node
import { useColor } from './color.ts';
import { main } from './main.ts';
import { progressLine } from './terminal.ts';

const { stdout, stderr } = process;

process.exitCode = await main(process.argv.slice(2), {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  color: {
    stdout: useColor(process.env, process.stdout.isTTY === true),
    stderr: useColor(process.env, process.stderr.isTTY === true),
  },
  ...(stdout.isTTY && { width: stdout.columns }),
  ...(stderr.isTTY &&
    process.env['TERM'] !== 'dumb' && {
      progress: progressLine((text) => stderr.write(text), () => stderr.columns),
    }),
});
