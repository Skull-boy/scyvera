import { readdir, readFile, writeFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));

// GitHub Pages skips directories that begin with an underscore unless this file
// exists. Astro emits its bundles in dist/_astro/, so the site would lose all CSS
// and JS without it.
await writeFile(join(dist, '.nojekyll'), '');

const forbidden = [
  /cachyos/i,
  /x86_64/i,
  /glibc/i,
  /\/home\/trout/i,
  /452\.2/,
];

const textExtensions = new Set(['.html', '.css', '.js', '.json', '.txt', '.xml', '.svg', '.map', '.md', '.vtt']);

async function* walk(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      yield* walk(path);
    } else if (entry.isFile()) {
      yield path;
    }
  }
}

let checked = 0;

for await (const file of walk(dist)) {
  if (!textExtensions.has(extname(file))) continue;

  const text = await readFile(file, 'utf8');
  checked += 1;

  for (const pattern of forbidden) {
    if (pattern.test(text)) {
      throw new Error(`Privacy guard: ${file} matches ${pattern}`);
    }
  }
}

console.log(`finalized dist/.nojekyll; privacy scan clean across ${checked} text files`);
