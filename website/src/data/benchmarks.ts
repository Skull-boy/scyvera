import raw from './benchmark.json';

export type ProfileId = 'clean' | 'noisy' | 'governed';

export interface BenchCell {
  profile: ProfileId;
  files: number;
  score: number;
  findings: number;
  governed: number;
  e2e_median_ms: number;
  e2e_p95_ms: number;
  scan_median_ms: number;
  rss_median_mb: number;
}

export interface Benchmark {
  source: string;
  measured_at: string | null;
  commit: string | null;
  scyvera_version: string | null;
  platform: string;
  protocol: {
    headline: string;
    repeats: number | null;
    scan_repeats: number | null;
    cache_state: string | null;
  };
  cells: BenchCell[];
}

export const benchmark = raw as Benchmark;

export const scales = [1000, 5000, 10000, 50000] as const;

export const profiles: { id: ProfileId; label: string }[] = [
  { id: 'clean', label: 'Clean' },
  { id: 'noisy', label: 'Noisy' },
  { id: 'governed', label: 'Governed' },
];

export function getCell(profile: ProfileId, files: number): BenchCell | undefined {
  return benchmark.cells.find((cell) => cell.profile === profile && cell.files === files);
}

export function seconds(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—';
  return (ms / 1000).toFixed(1);
}
