#!/usr/bin/env bash
# Build synthetic truncated copies (25/50/75%) of a public hive from the
# gitignored cache. Output stays under the cache (never commit these bytes).
#
# Prerequisites: ./scripts/fetch-samples.sh
#
# Usage:
#   ./scripts/truncate-samples.sh
#   ./scripts/truncate-samples.sh --sample-id yarp-bigdatahive
#   ./scripts/truncate-samples.sh --cache-dir /tmp/registry-spike-cache
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE="${ROOT}/cache"
SAMPLE_ID="yarp-bigdatahive"
PERCENTS=(25 50 75)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cache-dir)
      shift
      CACHE="${1:?--cache-dir requires a path}"
      shift
      ;;
    --sample-id)
      shift
      SAMPLE_ID="${1:?--sample-id requires an id}"
      shift
      ;;
    -h|--help)
      sed -n '1,14p' "$0"
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

SRC="${CACHE}/${SAMPLE_ID}"
if [[ ! -f "${SRC}" ]]; then
  echo "error: missing ${SRC}; run ./scripts/fetch-samples.sh first" >&2
  exit 1
fi

OUT_DIR="${CACHE}/truncated"
mkdir -p "${OUT_DIR}"

python3 - "${SRC}" "${OUT_DIR}" "${SAMPLE_ID}" "${PERCENTS[@]}" <<'PY'
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
sample_id = sys.argv[3]
percents = [int(p) for p in sys.argv[4:]]
data = src.read_bytes()
total = len(data)
if total == 0:
    raise SystemExit(f"error: source {src} is empty")

for pct in percents:
    n = max(1, (total * pct) // 100)
    dest = out_dir / f"{sample_id}.trunc{pct}.bin"
    dest.write_bytes(data[:n])
    print(f"wrote {dest.name} ({n}/{total} bytes, {pct}%)")
PY
