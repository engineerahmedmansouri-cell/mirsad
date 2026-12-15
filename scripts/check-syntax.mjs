#!/usr/bin/env node
// Parse-check every JavaScript module in the repository. Used by CI and by
// `npm run lint`. It is not a style linter: it catches the one mistake that
// breaks everything for a user, a file that will not load.

import { readdir, stat } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const run = promisify(execFile);
const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const SKIP = new Set(['node_modules', '.git', 'dist']);

/**
 * @param {string} directory
 * @returns {Promise<string[]>}
 */
async function collect(directory) {
  /** @type {string[]} */
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (SKIP.has(entry.name)) continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collect(path)));
    } else if (/\.(js|mjs)$/.test(entry.name)) {
      files.push(path);
    }
  }
  return files;
}

const files = await collect(ROOT);
let failed = 0;
for (const file of files) {
  try {
    await stat(file);
    await run(process.execPath, ['--check', file]);
  } catch (error) {
    failed += 1;
    console.error('✗ ' + relative(ROOT, file));
    console.error(String(/** @type {any} */ (error).stderr || error));
  }
}

if (failed) {
  console.error('\n' + failed + ' ملف فيه خطأ صياغة من ' + files.length);
  process.exitCode = 1;
} else {
  console.log('✓ ' + files.length + ' ملف اتفحص، مفيش أخطاء صياغة');
}
