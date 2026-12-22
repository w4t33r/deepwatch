#!/usr/bin/env node
import { useColor } from './color.ts';
import { main } from './main.ts';

const { stdout } = process;

process.exitCode = await main(process.argv.slice(2), {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  color: {
    stdout: useColor(process.env, process.stdout.isTTY === true),
    stderr: useColor(process.env, process.stderr.isTTY === true),
  },
  ...(stdout.isTTY && { width: stdout.columns }),
});
