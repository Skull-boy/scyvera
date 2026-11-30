import { readdir, readFile, writeFile, mkdir } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

// The website never reads the raw benchmark artifact at runtime. This script
// selects the newest stored result, keeps only the fields the page renders, and
// drops the environment block so hardware details cannot leak into the build.
const here = dirname(fileURLToPath(import.meta.url));
const resultsDir = join(here, '..', '..', 'benchmarks', 'results');
const outFile = join(here, '..', 'src', 'data', 'benchmark.json');

const files = (await readdir(resultsDir))
  .filter((name) => name.endsWith('.json'))
  .sort();

if (files.length === 0) {
  throw new Error(`No benchmark results found in ${resultsDir}`);
}

const source = files[files.length - 1];
const raw = JSON.parse(await readFile(join(resultsDir, source), 'utf8'));

if (!Array.isArray(raw.cells) || raw.cells.length === 0) {
  throw new Error(`${source} has no measured cells`);
}

const platform = source.includes('linux') ? 'Linux' : 'unknown';

const out = {
  source,
  measured_at: raw.environment?.measured_at ?? null,
  commit: raw.environment?.commit ?? null,
  scyvera_version: raw.environment?.scyvera_version ?? null,
  platform,
  protocol: {
    headline: raw.protocol?.headline ?? 'median',
    repeats: raw.protocol?.repeats ?? null,
    scan_repeats: raw.protocol?.scan_repeats ?? null,
    cache_state: raw.protocol?.cache_state ?? null,
  },
  cells: raw.cells.map((cell) => ({
    profile: cell.profile,
    files: cell.files,
    score: cell.score,
    findings: cell.findings,
    governed: cell.governed,
    e2e_median_ms: cell.end_to_end_ms?.median ?? null,
    e2e_p95_ms: cell.end_to_end_ms?.p95 ?? null,
    scan_median_ms: cell.scan_ms?.median ?? null,
    rss_median_mb: cell.peak_rss_mb?.median ?? null,
  })),
};

await mkdir(dirname(outFile), { recursive: true });
await writeFile(outFile, `${JSON.stringify(out, null, 2)}\n`);
console.log(`synced ${source} -> ${outFile}`);
