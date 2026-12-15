#!/usr/bin/env node
// mirsad — read-only web security auditor with an Arabic report.
// MIT licensed. See LICENSE.

import { run } from '../src/cli/run.js';

// A pipe that closes early (`mirsad checks | head`) is not an error worth a
// stack trace.
process.stdout.on('error', (error) => {
  if (/** @type {any} */ (error)?.code === 'EPIPE') process.exit(0);
});

const code = await run(process.argv.slice(2));
process.exitCode = code;
