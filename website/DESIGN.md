# Scyvera website: design system

Direction: **Clearance**. The page is a contract dossier rendered as a working instrument. This file
is the source of truth for tone, grid, type, captions, the logo, and the demo video. Change it
before changing the CSS.

## 1. Tone map

Tone encodes meaning. Sections that share a tone are joined into one band; bands alternate, so no
two unrelated sections share a tone by accident.

| Band | Sections | Tone | Why |
| --- | --- | --- | --- |
| Instrument | Hero | plum-950 | The gate is running. Action, live state. |
| Dossier | Audit, Contract | paper | Documents you read: the scan report and the contract file. |
| Runtime | Loop, See it run, Runtimes, Plug it into the host | plum-900 | Things that execute: the four commands, the recorded run, the image, and the hosts it runs in (guardrails, MCP, skill, CI). |
| Evidence | Proof, More receipts, Benchmarks | paper | Receipts: the governed score, evals, conformance, vectors, self-check, and the measured numbers. |
| Close | Install, Footer | plum-950 | The last action, then the colophon. |

Butter is a signal, not a decoration. It appears only as:

- the proof ticket (the single large butter field on the page);
- the ALLOW stamp and the highlighted `permissions` / `approvals` keys;
- the primary call to action;
- focus rings and text selection.

Coral is reserved for denial. Sage is reserved for governed findings.

### Band mechanics

- A band opens with a full-bleed 1px rule in the opposite tone and its full band padding.
- Sections inside a band are separated by a hairline inside the grid and a smaller padding step.
  Same document, next page.
- Plum bands share one grain texture. Paper bands are flat.
- Paper (`#ebe3d3`) is a step deeper than bone (`#f4eee3`) so large areas do not glare. Bone is
  kept for figures that sit on paper.

## 2. Grid and spacing

| Token | Mobile (<768) | Tablet (768+) | Desktop (1024+) |
| --- | --- | --- | --- |
| Columns | 4 | 8 | 12 |
| Gutter | 24px | 32px | 48px |
| Outer margin | 20px | 32px | 48px |
| Max width | | | 1320px |

Shared layouts, all on the 12-column grid at desktop:

- Section head: heading in columns 1-6, lede in columns 7-11, top-aligned.
- Figure + notes: figure in columns 1-7, notes in columns 9-12 (audit, contract, runtimes).
- Ticket + copy: ticket in columns 1-5, copy in columns 7-11 (proof).
- Hero: copy in columns 1-7, gate in columns 8-12 (at least 520px at 1440).
- Full figure: columns 1-12 (loop, video, benchmark table).
- Toolkit pairs: two items per row, columns 1-6 and 7-12, image above text. Every image is a
  render of a captured run (`public/media/proof/`), with the output repeated in its alt text.

Vertical rhythm on an 8px base:

| Token | Value |
| --- | --- |
| `--band-pad` | 96px mobile, 128px desktop |
| `--section-pad` | 80px mobile, 96px desktop (between sections inside a band) |
| `--head-gap` | 20px (heading to lede when stacked) |
| `--content-gap` | 48px (head to content) |
| `--caption-gap` | 14px (figure to caption) |

Measures: body 64ch, lede 48ch, captions 52ch.

## 3. Type

| Role | Size | Line height | Tracking | Weight |
| --- | --- | --- | --- | --- |
| Hero | 56-112px | 0.92 | -0.05em | 600 |
| h2 | 40-68px | 0.95 | -0.04em | 600 |
| h3 | 22-26px | 1.15 | -0.02em | 600 |
| Lede | 18-21px | 1.55 | 0 | 400 |
| Body | 17-18px | 1.6 | 0 | 400 |
| Figure caption | 13px | 1.5 | 0 | 400 |
| Meta label | 12px | 1.4 | 0 | 500 |
| Code | 13-14px | 1.7 | 0 | 400 |

Bricolage Grotesque for display, Public Sans for text, JetBrains Mono only for code, paths and
versions. Headings use `text-wrap: balance`; body uses `text-wrap: pretty`. Benchmarks use tabular
numbers. Sentence case everywhere: no all-caps labels, no middle-dot meta strings, no arrows
appended to links.

## 4. Captions

| Role | Class | Size | Colour | Rules |
| --- | --- | --- | --- | --- |
| Figure caption | `.figcap` | 0.8125rem / 1.5 | 60% foreground (64% on paper) | Max 52ch, figure's left edge, 1px top rule, 12px padding |
| Meta label | `.meta` | 0.75rem / 1.4 | 50% foreground (60% on paper) | Sentence case; mono only for code, paths, versions |

Every caption and meta label measures at least 4.5:1 against its band. Captions carry evidence or
orientation ("Read-only. No code executed."), never decoration.

## 5. Logo

The mark is the real Scyvera mark from `assets/scyvera.png`: a gold corner bracket, a silver
chevron, and a blue corner bracket. No other symbol is used.

| File | What | Used in |
| --- | --- | --- |
| `src/components/Logo.astro` (`variant="color"`) | Vector redraw of the three shapes, measured from the raster | Nav, 404 brand link |
| `src/components/Logo.astro` (`variant="mono"`) | Same geometry, `currentColor` | Proof ticket (plum on butter), anywhere on paper |
| `public/brand/scyvera-mark-metal.webp` (+ `.png`) | The raster, cropped, background keyed to alpha | Footer, 404, OG card, video |
| `public/favicon.svg`, `favicon-32.png`, `apple-touch-icon.png` | Flat colour mark on a plum tile | Browser chrome |

The silver chevron disappears on paper, so the mark on paper always uses the mono variant. The
wordmark is typeset in Bricolage, never extracted from the raster.

## 6. Demo video

`See it run` sits in the runtime band, after the loop. The video is a real run: every command was
executed against this repository or a sample agent, and the terminal frames replay the captured
output. See `public/media/README.md` for how it was made.

- The poster loads first; the video uses `preload="metadata"` and loads only near the viewport.
- It plays muted and looped while visible and pauses off-screen.
- With `prefers-reduced-motion`, it never autoplays; the poster and a play button stay.
- Captions ship as WebVTT; the MP4 is linked as a fallback.
