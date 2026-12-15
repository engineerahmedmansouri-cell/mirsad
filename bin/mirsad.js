#!/usr/bin/env node
// mirsad — read-only web security auditor with an Arabic report.
// MIT licensed. See LICENSE.

import { run } from '../src/cli/run.js';

const code = await run(process.argv.slice(2));
process.exitCode = code;
