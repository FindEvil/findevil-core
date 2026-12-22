#!/usr/bin/env python3
"""Public-sample parser smoke for arm64 backend images (#662 AC-4).

Verifies fe-evtx JSONL line counts and fe-mft summary counts against pinned
expectations in scripts/arm64_public_sample_expectations.json.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTATIONS = ROOT / "scripts" / "arm64_public_sample_expectations.json"


def _run_dump(
    cmd: list[str], *, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        cwd=cwd,
    )


def _count_evtx_json_lines(stdout: str) -> int:
    return sum(1 for line in stdout.splitlines() if line.strip().startswith("{"))


def _parse_fe_mft_records(stderr: str) -> int | None:
    match = re.search(r"fe-mft-summary\s+records=(\d+)", stderr)
    return int(match.group(1)) if match else None


def smoke_evtx(fe_evtx: Path, evtx_path: Path, expected: dict) -> list[str]:
    errors: list[str] = []
    fe_proc = _run_dump([str(fe_evtx), str(evtx_path)])
    if fe_proc.returncode != 0:
        errors.append(f"fe-evtx failed ({fe_proc.returncode}): {fe_proc.stderr[:500]}")
        return errors
    fe_n = _count_evtx_json_lines(fe_proc.stdout)
    pin = expected.get("json_lines")
    if pin is not None and fe_n != pin:
        errors.append(f"evtx pinned count mismatch: got {fe_n}, expected {pin}")
    return errors


def smoke_mft(fe_mft: Path, mft_path: Path, expected: dict) -> list[str]:
    errors: list[str] = []
    proc = _run_dump(
        [str(fe_mft), "-o", "jsonl", str(mft_path)],
    )
    if proc.returncode != 0:
        errors.append(f"fe-mft failed ({proc.returncode}): {proc.stderr[:500]}")
        return errors
    records = _parse_fe_mft_records(proc.stderr)
    if records is None:
        errors.append("fe-mft summary missing from stderr")
        return errors
    pin = expected.get("records")
    if pin is not None and records != pin:
        errors.append(f"mft pinned record mismatch: got {records}, expected {pin}")
    if records <= 0:
        errors.append("mft record count must be > 0")
    return errors


def main() -> int:
    if len(sys.argv) < 4:
        print(
            "usage: arm64_smoke_parser_binaries.py CACHE_DIR FE_EVTX FE_MFT",
            file=sys.stderr,
        )
        return 2
    cache = Path(sys.argv[1]).resolve()
    fe_evtx = Path(sys.argv[2])
    fe_mft = Path(sys.argv[3])
    expectations = json.loads(EXPECTATIONS.read_text(encoding="utf-8"))

    evtx_rel = expectations["evtx"]["corpus_relpath"]
    mft_rel = expectations["mft"]["corpus_relpath"]
    evtx_file = cache / evtx_rel
    mft_file = cache / mft_rel
    missing = [p for p in (evtx_file, mft_file) if not p.is_file()]
    if missing:
        print(f"missing public samples: {missing}", file=sys.stderr)
        return 1

    errors: list[str] = []
    errors.extend(smoke_evtx(fe_evtx, evtx_file, expectations["evtx"]))
    errors.extend(smoke_mft(fe_mft, mft_file, expectations["mft"]))
    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1
    print("arm64-smoke-parser-binaries: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
