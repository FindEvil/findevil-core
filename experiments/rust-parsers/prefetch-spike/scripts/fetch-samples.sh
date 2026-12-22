#!/usr/bin/env bash
# Fetch public prefetch samples listed in samples/manifest.json into a
# gitignored cache, verifying SHA-256. Nothing here is customer evidence.
#
# Usage:
#   ./scripts/fetch-samples.sh
#   ./scripts/fetch-samples.sh --cache-dir /tmp/prefetch-spike-cache
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MANIFEST="${ROOT}/samples/manifest.json"
CACHE="${ROOT}/cache"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cache-dir)
      shift
      CACHE="${1:?--cache-dir requires a path}"
      shift
      ;;
    -h|--help)
      sed -n '1,12p' "$0"
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "${MANIFEST}" ]]; then
  echo "error: manifest not found at ${MANIFEST}" >&2
  exit 1
fi

mkdir -p "${CACHE}"

python3 - "${MANIFEST}" "${CACHE}" <<'PY'
import hashlib
import json
import pathlib
import sys
import urllib.request

manifest_path = pathlib.Path(sys.argv[1])
cache_dir = pathlib.Path(sys.argv[2])
doc = json.loads(manifest_path.read_text(encoding="utf-8"))
samples = doc.get("samples") or []
if not samples:
    print("error: manifest has no samples", file=sys.stderr)
    sys.exit(1)

ok = 0
for sample in samples:
    sample_id = sample["id"]
    url = sample["url"]
    expected = sample["sha256"].lower()
    dest = cache_dir / sample_id
    if dest.is_file():
        digest = hashlib.sha256(dest.read_bytes()).hexdigest()
        if digest == expected:
            print(f"ok (cached) {sample_id}")
            ok += 1
            continue
        print(f"re-fetch {sample_id}: cache hash mismatch", file=sys.stderr)

    print(f"fetch {sample_id}")
    with urllib.request.urlopen(url) as resp:
        data = resp.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        print(
            f"error: SHA-256 mismatch for {sample_id}\n"
            f"  expected {expected}\n"
            f"  got      {digest}",
            file=sys.stderr,
        )
        sys.exit(1)
    dest.write_bytes(data)
    ok += 1
    print(f"ok {sample_id} ({len(data)} bytes)")

unavailable = doc.get("unavailable") or []
for item in unavailable:
    print(f"note: {item.get('id', item)}: {item.get('status', 'unavailable')}")

print(f"fetched/verified {ok}/{len(samples)} samples into {cache_dir}")
PY
