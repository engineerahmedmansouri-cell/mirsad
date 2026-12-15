#!/usr/bin/env node
// Bundle the browser demo into one file.
//
// Why a bundler at all: the page has to work from a file:// URL, with no server
// and no install, and browsers refuse ES module imports over file://. So the
// modules get wrapped in a tiny registry and inlined into one HTML file.
//
// The transform handles exactly the syntax this project uses: named imports from
// relative paths, `export const`, `export function`, `export class`, and
// `export { a, b }`. It refuses anything else loudly rather than shipping a page
// that silently fails in a browser.

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, resolve, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const pkg = JSON.parse(await readFile(resolve(ROOT, 'package.json'), 'utf8'));
const ENTRY = resolve(ROOT, 'web/app.js');
const OUT = resolve(ROOT, 'dist/mirsad-web.html');

/** @type {Map<string, string>} */
const modules = new Map();

/**
 * @param {string} file
 * @returns {Promise<void>}
 */
async function collect(file) {
  if (modules.has(file)) return;
  const source = await readFile(file, 'utf8');
  const importPattern = /^\s*import\s+\{([^}]*)\}\s+from\s+['"]([^'"]+)['"];?\s*$/gm;
  const deps = [];
  let match;
  while ((match = importPattern.exec(source))) {
    const specifier = match[2];
    if (!specifier.startsWith('.')) {
      throw new Error('import خارجي غير مدعوم في الباندل: ' + specifier + ' في ' + file);
    }
    deps.push(resolve(dirname(file), specifier));
  }
  modules.set(file, source);
  for (const dep of deps) await collect(dep);
}

/**
 * @param {string} file
 * @param {string} source
 * @returns {string}
 */
function transform(file, source) {
  const id = relative(ROOT, file).replace(/\\/g, '/');
  let output = source;

  output = output.replace(
    /^\s*import\s+\{([^}]*)\}\s+from\s+['"]([^'"]+)['"];?\s*$/gm,
    (_, names, specifier) => {
      const depId = relative(ROOT, resolve(dirname(file), specifier)).replace(/\\/g, '/');
      const bindings = names
        .split(',')
        .map((name) => name.trim())
        .filter(Boolean)
        .map((name) => {
          const [original, alias] = name.split(/\s+as\s+/);
          return alias ? original + ': ' + alias : original;
        })
        .join(', ');
      return 'const { ' + bindings + ' } = __require(' + JSON.stringify(depId) + ');';
    }
  );

  const exported = [];
  output = output.replace(/^export\s+const\s+([A-Za-z_$][\w$]*)/gm, (_, name) => {
    exported.push(name);
    return 'const ' + name;
  });
  output = output.replace(/^export\s+(async\s+)?function\s+([A-Za-z_$][\w$]*)/gm, (_, asyncKeyword, name) => {
    exported.push(name);
    return (asyncKeyword || '') + 'function ' + name;
  });
  output = output.replace(/^export\s+class\s+([A-Za-z_$][\w$]*)/gm, (_, name) => {
    exported.push(name);
    return 'class ' + name;
  });
  output = output.replace(/^export\s*\{([^}]*)\};?\s*$/gm, (_, names) => {
    for (const name of names.split(',').map((item) => item.trim()).filter(Boolean)) {
      exported.push(name);
    }
    return '';
  });

  if (/^\s*export\s/m.test(output)) {
    throw new Error('صيغة تصدير غير مدعومة في ' + id + ' — الباندل هيطلع مكسور، فوقفنا.');
  }

  const assignments = [...new Set(exported)].map((name) => '  exports.' + name + ' = ' + name + ';').join('\n');
  return '__define(' + JSON.stringify(id) + ', function (exports, __require) {\n' + output + '\n' + assignments + '\n});';
}

async function main() {
  await collect(ENTRY);
  const chunks = [];
  for (const [file, source] of modules) chunks.push(transform(file, source));

  const runtime = `const __modules = {};
function __define(id, factory) { __modules[id] = { factory, exports: {}, loaded: false }; }
function __require(id) {
  const module = __modules[id];
  if (!module) throw new Error('module not found: ' + id);
  if (!module.loaded) { module.loaded = true; module.factory(module.exports, __require); }
  return module.exports;
}`;

  const script = (runtime + '\n' + chunks.join('\n\n') + '\n__require(' + JSON.stringify('web/app.js') + ');\n')
    // A module that mentions the closing script tag (a matcher, a code sample)
    // would end the inline block early and dump source onto the page. The
    // escaped form is the same character to JavaScript in both a string and a
    // regex, and it cannot close the tag.
    .replace(/<\/script/gi, '<\\/script');

  const source = await readFile(resolve(ROOT, 'web/index.html'), 'utf8');
  // The page footer shows the version. package.json is the only place it lives,
  // so the number is stamped here instead of being kept in the HTML by hand.
  const html = source.replace(/(مِرصاد\s+)\d+\.\d+\.\d+/g, '$1' + pkg.version);
  const bundled = html.replace(
    /<script type="module" src="\.\/app\.js"><\/script>/,
    '<script>\n' + script + '</script>'
  );
  if (bundled === html) throw new Error('مش لاقي وسم السكربت في web/index.html');

  await mkdir(dirname(OUT), { recursive: true });
  await writeFile(OUT, bundled, 'utf8');
  console.log('اتكتب: ' + relative(ROOT, OUT) + ' (' + Math.round(bundled.length / 1024) + ' كيلوبايت، ' + modules.size + ' ملف)');
}

main().catch((error) => {
  console.error('فشل البناء: ' + error.message);
  process.exitCode = 1;
});
