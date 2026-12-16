#!/usr/bin/env bash
# Prepare mutants and suites, then run the study. Needs universalmutator 1.14.1,
# the Python test dependencies, node_modules in runtimes/ts, and cargo.
# Usage, from the repository root: mutation_study.sh WORKDIR [SAMPLE]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(realpath -m "$1")"; sample="${2:-400}"
mkdir -p "$work"/{mut/py,mut/ts,mut/rs,suites,copies,out}
python "$here/decision_lines.py" "$work/mut"
prepare() { mutate "$2" "$3" --noCheck --lines "$work/mut/$1.lines" --mutantDir "$work/mut/$1" > "$work/mut/$1.log"; }
prepare py src/scyvera/enforcer.py python
prepare ts runtimes/ts/src/enforcer.ts javascript
prepare rs runtimes/rs/src/enforcer.rs rust
PYTHONPATH="$here" python - "$work/suites" <<'PY'
import json, random, sys
from pathlib import Path
import generate as g
out, version = Path(sys.argv[1]), 2
for name in ("v1", "v2"):
    g.write_suite(out / name, [{**json.loads(p.read_text()), "suite_version": version}
                               for p in Path("vectors", name).glob("*/*.json")], version)
rng = random.Random(1)
g.write_suite(out / "generated", [g.envelope(i, "generated", g.case(rng), "Generated.", version)
                                  for i in range(2000)], version)
PY
for runtime in py ts rs; do
  python "$here/mutation_study.py" "$runtime" --mutants "$work/mut/$runtime" --suites "$work/suites" \
    --work "$work/copies" --out "$work/out/mutation-$runtime.json" --sample "$sample"
done
python "$here/mutation_summary.py" "$work/out"
