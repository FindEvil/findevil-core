#!/usr/bin/env bash
# On-demand prefetch comparison: fetch public samples, run libscca + frnsc-prefetch,
# diff record_to_ocsf fields, and time single-file + batch (median of N).
#
# NOT part of make check / make verify.
#
# Usage:
#   ./scripts/run-harness.sh
#   ./scripts/run-harness.sh --skip-fetch --repeats 7
#   LIBSCCA_PYTHON=/path/to/python ./scripts/run-harness.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MANIFEST="${ROOT}/samples/manifest.json"
CACHE="${ROOT}/cache"
STAGED="${ROOT}/cache/staged"
OUT="${ROOT}/output"
REPEATS=7
SKIP_FETCH=0
PYTHON_BIN="${LIBSCCA_PYTHON:-python3}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cache-dir) shift; CACHE="${1:?}"; STAGED="${CACHE}/staged"; shift ;;
    --out-dir) shift; OUT="${1:?}"; shift ;;
    --repeats) shift; REPEATS="${1:?}"; shift ;;
    --skip-fetch) SKIP_FETCH=1; shift ;;
    --python) shift; PYTHON_BIN="${1:?}"; shift ;;
    -h|--help) sed -n '1,16p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "${CACHE}" "${STAGED}" "${OUT}/libscca" "${OUT}/frnsc"

if [[ "${SKIP_FETCH}" -eq 0 ]]; then
  "${ROOT}/scripts/fetch-samples.sh" --cache-dir "${CACHE}"
fi

echo "==> build prefetch-compare (frnsc-prefetch)"
(
  cd "${ROOT}"
  cargo build -p prefetch-compare --release
)
COMPARE_BIN="${ROOT}/target/release/prefetch-compare"
BASELINE="${ROOT}/scripts/libscca_baseline.py"

# Prefer a venv that has production libscca-python if PYTHONPATH/LIBSCCA_PYTHON unset.
if ! "${PYTHON_BIN}" -c "import pyscca" 2>/dev/null; then
  if [[ -x /tmp/pf-venv/bin/python ]]; then
    PYTHON_BIN=/tmp/pf-venv/bin/python
  fi
fi
if ! "${PYTHON_BIN}" -c "import pyscca" 2>/dev/null; then
  echo "error: pyscca not importable with ${PYTHON_BIN}; install libscca-python==20260527" >&2
  exit 1
fi
echo "libscca via: ${PYTHON_BIN} ($("${PYTHON_BIN}" -c 'import pyscca; print(pyscca.get_version())'))"

# Stage cache blobs under their upstream .pf basenames so frnsc hash-from-name works.
python3 - "${MANIFEST}" "${CACHE}" "${STAGED}" <<'PY'
import json, pathlib, shutil, sys
manifest, cache, staged = map(pathlib.Path, sys.argv[1:])
doc = json.loads(manifest.read_text(encoding="utf-8"))
for sample in doc["samples"]:
    sid = sample["id"]
    src = cache / sid
    if not src.is_file():
        raise SystemExit(f"missing cache for {sid}")
    name = pathlib.Path(sample["repo_path"]).name
    dest_dir = staged / sid
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    shutil.copy2(src, dest)
    print(f"staged {sid} -> {dest}")
PY

mapfile -t SAMPLE_ROWS < <(python3 - "${MANIFEST}" "${STAGED}" <<'PY'
import json, pathlib, sys
manifest, staged = map(pathlib.Path, sys.argv[1:])
doc = json.loads(manifest.read_text(encoding="utf-8"))
for sample in doc["samples"]:
    sid = sample["id"]
    name = pathlib.Path(sample["repo_path"]).name
    print(f"{sid}\t{staged / sid / name}")
PY
)

for row in "${SAMPLE_ROWS[@]}"; do
  sid="${row%%$'\t'*}"
  pf="${row#*$'\t'}"
  if [[ ! -f "${pf}" ]]; then
    echo "error: missing staged sample ${sid} at ${pf}" >&2
    exit 1
  fi
  echo "==> parse libscca ${sid}"
  "${PYTHON_BIN}" "${BASELINE}" "${pf}" "${sid}" > "${OUT}/libscca/${sid}.json"
  echo "==> parse frnsc ${sid}"
  # status=unsupported is a valid outcome (do not abort the harness)
  set +e
  "${COMPARE_BIN}" "${pf}" "${sid}" > "${OUT}/frnsc/${sid}.json"
  rc=$?
  set -e
  if [[ "${rc}" -ne 0 ]]; then
    python3 - "${OUT}/frnsc/${sid}.json" "${sid}" "${pf}" <<'PY'
import json, pathlib, sys
out, sid, path = sys.argv[1], sys.argv[2], sys.argv[3]
pathlib.Path(out).write_text(
    json.dumps(
        {
            "status": "unsupported",
            "reader": "frnsc-prefetch",
            "sample_id": sid,
            "path": path,
            "error": "prefetch-compare exited non-zero",
        }
    )
    + "\n",
    encoding="utf-8",
)
PY
  fi
done

echo "==> benchmarks (repeats=${REPEATS})"
python3 - "${OUT}" "${REPEATS}" "${PYTHON_BIN}" "${BASELINE}" "${COMPARE_BIN}" "${STAGED}" "${MANIFEST}" <<'PY'
import json, pathlib, platform, statistics, subprocess, sys, time

out, repeats_s, py, baseline, compare_bin, staged, manifest = sys.argv[1:]
repeats = max(5, int(repeats_s))
out = pathlib.Path(out)
staged = pathlib.Path(staged)
samples = json.loads(pathlib.Path(manifest).read_text(encoding="utf-8"))["samples"]
paths = []
for s in samples:
    sid = s["id"]
    name = pathlib.Path(s["repo_path"]).name
    paths.append((sid, staged / sid / name))


def median(xs):
    return float(statistics.median(xs)) if xs else None


def time_once(cmd):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    wall = time.perf_counter() - t0
    return wall, p.returncode, p.stderr


rows = []

# Single-file medians
for sid, pf in paths:
    pf = str(pf)
    for reader, cmd in (
        ("libscca", [py, baseline, pf, sid]),
        ("frnsc", [compare_bin, pf, sid]),
    ):
        walls = []
        for _ in range(repeats):
            wall, rc, err = time_once(cmd)
            if rc != 0 and reader == "libscca":
                raise SystemExit(f"bench libscca failed for {sid}: {err}")
            # frnsc may exit 0 with status=unsupported JSON; non-zero is unexpected
            if rc != 0 and reader == "frnsc":
                walls = []
                break
            walls.append(wall)
        key = "libscca_median_s" if reader == "libscca" else "frnsc_median_s"
        existing = next((r for r in rows if r["mode"] == "single" and r["label"] == sid), None)
        if existing is None:
            existing = {
                "mode": "single",
                "label": sid,
                "libscca_median_s": None,
                "frnsc_median_s": None,
            }
            rows.append(existing)
        existing[key] = median(walls)

# Batch: one process invocation that parses all files sequentially
def batch_libscca():
    code = r"""
import json, sys, time
sys.path.insert(0, sys.argv[1])
from libscca_baseline import extract
pairs = json.loads(sys.argv[2])
t0 = time.perf_counter()
for sid, path in pairs:
    extract(path, sid)
print(time.perf_counter() - t0)
"""
    script_dir = str(pathlib.Path(baseline).parent)
    pairs = [[sid, str(pf)] for sid, pf in paths]
    walls = []
    for _ in range(repeats):
        p = subprocess.run(
            [py, "-c", code, script_dir, json.dumps(pairs)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if p.returncode != 0:
            raise SystemExit(f"batch libscca failed: {p.stderr}")
        walls.append(float(p.stdout.strip().splitlines()[-1]))
    return median(walls)


def batch_frnsc():
    walls = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        for sid, pf in paths:
            p = subprocess.run(
                [compare_bin, str(pf), sid],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            if p.returncode != 0:
                return None
        walls.append(time.perf_counter() - t0)
    return median(walls)


rows.append(
    {
        "mode": "batch",
        "label": "all-manifest-samples",
        "libscca_median_s": batch_libscca(),
        "frnsc_median_s": batch_frnsc(),
    }
)

doc = {
    "repeats": repeats,
    "machine": platform.node(),
    "platform": platform.platform(),
    "python": py,
    "method": {
        "wall": "time.perf_counter around each reader process (single) or sequential parse (batch)",
        "single": "median of N independent process starts per sample",
        "batch": "median of N runs that parse every manifest sample in one timed scope",
    },
    "rows": rows,
}
(out / "benchmarks.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
print("wrote", out / "benchmarks.json")
PY

python3 "${ROOT}/scripts/compare_fields.py" \
  --libscca-dir "${OUT}/libscca" \
  --frnsc-dir "${OUT}/frnsc" \
  --bench-json "${OUT}/benchmarks.json" \
  --report-json "${OUT}/compare_report.json" \
  --report-md "${OUT}/compare_tables.md"

{
  echo "## Prefetch evaluation harness tables (public samples only)"
  echo
  echo "Generated by \`scripts/run-harness.sh\`. Binaries stay in gitignored \`cache/\` / \`output/\`."
  echo
  cat "${OUT}/compare_tables.md"
} > "${OUT}/pr_tables.md"

echo "Harness complete. Tables: ${OUT}/pr_tables.md"
