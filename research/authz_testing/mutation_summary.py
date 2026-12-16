"""Print the detector table from the raw results of mutation_study.py."""
from __future__ import annotations

import json
import sys
from pathlib import Path

DETECTORS = ("unit", "v1", "v2", "generated")


def summarise(results: dict[str, list[dict]]) -> str:
    everything = [m for rows in results.values() for m in rows]
    columns = {**results, "all": everything}
    lines = ["detector    " + "".join(f"{name:>14}" for name in columns)]

    def row(label: str, test) -> None:
        cells = []
        for rows in columns.values():
            count = sum(1 for m in rows if test(m))
            cells.append(f"{count:>6} ({count / len(rows):>4.0%})")
        lines.append(f"{label:12}" + "".join(f"{cell:>14}" for cell in cells))

    for name in DETECTORS:
        row(name, lambda m, name=name: m[name])
    row("none", lambda m: not any(m[d] for d in DETECTORS))
    lines.append("")
    row("v2, not v1", lambda m: m["v2"] and not m["v1"])
    row("v1, not v2", lambda m: m["v1"] and not m["v2"])
    row("shared only", lambda m: (m["v2"] or m["generated"]) and not m["unit"])
    row("unit only", lambda m: m["unit"] and not (m["v2"] or m["generated"]))
    return "\n".join(lines)


def main() -> None:
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "results"
    runs = {}
    for runtime in ("py", "ts", "rs"):
        runs[runtime] = json.loads((folder / f"mutation-{runtime}.json").read_text(encoding="utf-8"))
    print("Valid mutants of the gate's decision code noticed by each detector")
    for runtime, run in runs.items():
        print(f"  {runtime}: {run['generated_mutants']} made, {run['tried']} tried, {run['valid']} valid, seed {run['seed']}")
    print()
    print(summarise({runtime: run["results"] for runtime, run in runs.items()}))
    print("\n'none' mixes mutants that change no behaviour with real gaps. It has not been")
    print("sorted, so these shares are not mutation scores. 'shared only' means v2 or the")
    print("generated scenarios noticed the mutant and the runtime's own gate tests did not.")


if __name__ == "__main__":
    main()
