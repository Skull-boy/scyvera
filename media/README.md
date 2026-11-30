# Demo video

`scyvera-demo.mp4` (H.264), `scyvera-demo.webm` (VP9), `scyvera-demo-poster.webp`, and
`scyvera-demo.vtt`. 26 seconds, 1920x1080, 30 fps. Embedded in the `See it run` section.

## How it was made

Made with the `/brag` skill (its `/brag-slim` workflow), using real runs only.

1. Every command was run for real on 2026-11-30, and its output captured:
   - `docker run --rm -v "$PWD:/work:ro" ghcr.io/skull-boy/scyvera:control audit /work` on this
     repository;
   - `scyvera audit . --generate contract.yaml --pack github-safe` and
     `scyvera up -- python agent.py` in `website/demo/triage-agent` (a sample agent; see its
     README);
   - `scyvera audit . --json` on this repository.
2. Frames were drawn in a headless browser with the site's own compiled CSS, fonts, and the real
   mark. The terminal panes replay the captured output line for line: commands are typed, output
   appears at reading speed. Text is coloured, never changed. Scene 4 shows the built site itself,
   framed at the proof section.
3. The contract in scene 2 is the generated draft plus the six lines added in review; those lines
   are marked `+` in the frame.
4. The soundtrack is synthesized (no samples, no voice). The page plays the video muted.

## What it does not show

- `scyvera up` v0 runs the command against the mounted workspace. It does not build a derived
  image or interpret the full contract; the gate decisions come from the agent's own
  `ContractEnforcer`, as in the sample.
- The image signatures were not verified for the video.

## Evidence images (`proof/`)

Each image in `proof/` is a render of one captured run on 2026-11-30, in the site's panel style, at
2x. The text is the exact output (stdout and stderr, as a terminal shows it); the alt text repeats
it. Commands:

| Image | Command |
| --- | --- |
| `guardrails.webp` | `scyvera up -- python agent.py` in `demo/budget-agent` |
| `mcp.webp` | `scyvera serve-mcp < frames.jsonl \| jq -r 'select(.id==2) \| .result.tools[].name'` |
| `skill.webp` | `head -4 skills/scyvera-governance/SKILL.md`; `python -m tools.lock_skill --verify` |
| `kit.webp` | `sh kits/n8n/verify.sh` |
| `eval.webp` | `scyvera eval implementations/langgraph/duplicate-issue-detector/evals/refund-agent.eval.yaml` |
| `check.webp` | `scyvera check contract.yaml --tier 0`; `scyvera check implementations/n8n/competitor-feature-parity-watcher --tier 1` |
| `vectors.webp` | `scyvera vectors` |
| `selfcheck.webp` | `docker run --rm ghcr.io/skull-boy/scyvera:control self-check` |
| `blast-radius-badge.svg` | The shields.io badge that `scyvera audit . --badge` links, saved locally |
