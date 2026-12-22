#!/usr/bin/env bash
# Offline checks: harness exits non-zero when a reader fails.
# No network / sample downloads. Invoked from cargo test / scripts/check.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/registry-spike-harness-XXXXXX")"
cleanup() { rm -rf "${TMP}"; }
trap cleanup EXIT

CACHE="${TMP}/cache"
OUT="${TMP}/output"
STAGED="${CACHE}/staged"
mkdir -p "${STAGED}/FakeHive" "${OUT}"

# Seed cache ids from the manifest so staging does not fail before reader checks.
python3 - "${ROOT}/samples/manifest.json" "${CACHE}" <<'PY'
import json, pathlib, sys
manifest, cache = map(pathlib.Path, sys.argv[1:])
cache.mkdir(parents=True, exist_ok=True)
for sample in json.loads(manifest.read_text())["samples"]:
    dest = cache / sample["id"]
    if not dest.is_file():
        dest.write_bytes(b"regf")
PY

# Extra staged group so discovery still has a hive if manifest staging is partial.
printf 'regf' > "${STAGED}/FakeHive/FakeHive"

FAIL_YARP="${TMP}/yarp_fail.py"
cat > "${FAIL_YARP}" <<'PY'
import sys
print("intentional yarp failure", file=sys.stderr)
sys.exit(1)
PY

OK_COMPARE="${TMP}/compare_ok"
cat > "${OK_COMPARE}" <<'SH'
#!/usr/bin/env bash
# Pretend registry-compare succeeded and wrote empty JSONL for both readers.
set -euo pipefail
group=""
out_dir=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --group) shift; group="${1:?}"; shift ;;
    --out-dir) shift; out_dir="${1:?}"; shift ;;
    *) shift ;;
  esac
done
: "${group:?}" "${out_dir:?}"
mkdir -p "${out_dir}"
: > "${out_dir}/${group}.fe-registry.jsonl"
: > "${out_dir}/${group}.notatin.jsonl"
exit 0
SH
chmod +x "${OK_COMPARE}"

export REGISTRY_SPIKE_YARP="${FAIL_YARP}"
export REGISTRY_SPIKE_COMPARE="${OK_COMPARE}"

# Without --keep-going, first reader failure must abort with exit 1.
set +e
"${ROOT}/scripts/run-harness.sh" \
  --cache-dir "${CACHE}" \
  --out-dir "${OUT}" \
  --skip-fetch \
  --skip-truncate \
  --skip-bench \
  >/dev/null 2>"${TMP}/stderr1"
rc=$?
set -e
if [[ "${rc}" -eq 0 ]]; then
  echo "expected non-zero exit when yarp fails; got 0" >&2
  cat "${TMP}/stderr1" >&2
  exit 1
fi
if ! grep -q 'yarp failed' "${TMP}/stderr1"; then
  echo "expected yarp failure message" >&2
  cat "${TMP}/stderr1" >&2
  exit 1
fi

# With --keep-going, harness should finish the loop then still exit non-zero.
set +e
"${ROOT}/scripts/run-harness.sh" \
  --cache-dir "${CACHE}" \
  --out-dir "${OUT}" \
  --skip-fetch \
  --skip-truncate \
  --skip-bench \
  --keep-going \
  >/dev/null 2>"${TMP}/stderr2"
rc=$?
set -e
if [[ "${rc}" -eq 0 ]]; then
  echo "expected non-zero exit with --keep-going after failures; got 0" >&2
  cat "${TMP}/stderr2" >&2
  exit 1
fi
if ! grep -q 'failure' "${TMP}/stderr2"; then
  echo "expected aggregated failure message" >&2
  cat "${TMP}/stderr2" >&2
  exit 1
fi

# registry-compare failure must also fail the harness (yarp ok).
OK_YARP="${TMP}/yarp_ok.py"
cat > "${OK_YARP}" <<'PY'
import argparse
from pathlib import Path
ap = argparse.ArgumentParser()
ap.add_argument("hive")
ap.add_argument("-o", required=True)
ap.add_argument("--meta")
args = ap.parse_args()
Path(args.o).write_text("")
if args.meta:
    Path(args.meta).write_text("{}")
PY

FAIL_COMPARE="${TMP}/compare_fail"
cat > "${FAIL_COMPARE}" <<'SH'
#!/usr/bin/env bash
echo "intentional registry-compare failure" >&2
exit 1
SH
chmod +x "${FAIL_COMPARE}"

export REGISTRY_SPIKE_YARP="${OK_YARP}"
export REGISTRY_SPIKE_COMPARE="${FAIL_COMPARE}"
rm -rf "${OUT}"
mkdir -p "${OUT}"

set +e
"${ROOT}/scripts/run-harness.sh" \
  --cache-dir "${CACHE}" \
  --out-dir "${OUT}" \
  --skip-fetch \
  --skip-truncate \
  --skip-bench \
  >/dev/null 2>"${TMP}/stderr3"
rc=$?
set -e
if [[ "${rc}" -eq 0 ]]; then
  echo "expected non-zero exit when registry-compare fails; got 0" >&2
  cat "${TMP}/stderr3" >&2
  exit 1
fi
if ! grep -q 'registry-compare failed' "${TMP}/stderr3"; then
  echo "expected registry-compare failure message" >&2
  cat "${TMP}/stderr3" >&2
  exit 1
fi

echo "test_harness_failures: ok"
