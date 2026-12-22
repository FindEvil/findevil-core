#!/usr/bin/env bash
# Download public samples and build the large files used by the comparison.
# Nothing here is customer evidence. The binaries are written under data/, which
# is gitignored.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA="$ROOT/data"
mkdir -p "$DATA"

fetch() {
  local url="$1" dest="$2"
  curl -fsSL -o "$dest" "$url"
}

fetch "https://raw.githubusercontent.com/log2timeline/plaso/34d63daad1beee52006f93de75ff17934700e3af/test_data/evtx/System.evtx" "$DATA/system.evtx"
fetch "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/Credential%20Access/kerberos_pwd_spray_4771.evtx" "$DATA/attack-a.evtx"
fetch "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/Execution/exec_sysmon_1_ftp.evtx" "$DATA/attack-b.evtx"
fetch "https://raw.githubusercontent.com/log2timeline/plaso/34d63daad1beee52006f93de75ff17934700e3af/test_data/MFT" "$DATA/public.mft"

python3 - "$DATA/attack-a.evtx" "$DATA/large.evtx" << 'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_bytes()
body = src[4096:]
body = body[: len(body) // 65536 * 65536]
reps = max(1, (48 * 1024 * 1024) // len(body))
pathlib.Path(sys.argv[2]).write_bytes(src[:4096] + body * reps)
print(f"large.evtx reps={reps}")
PY

if [[ ! -x "$ROOT/target/release/fe-mft" ]]; then
  echo "Build fe-mft first: cargo build --release -p fe-mft" >&2
  exit 1
fi
"$ROOT/target/release/fe-mft" --generate "$DATA/sample.mft" --entries 200
"$ROOT/target/release/fe-mft" --generate "$DATA/large.mft" --entries 65536
ls -lh "$DATA"
