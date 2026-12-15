// One place for the version number. package.json is the source of truth.

import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

export const VERSION = String(pkg.version || '0.0.0');
