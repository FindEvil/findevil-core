"""Measure MFT OCSF mapping design A vs B on a public amplified fixture (#339 T4).

Design A
  Rust ``fe-mft -o ocsf-bulk`` emits the final ``_source`` JSON. Python only
  splits each line and forwards the body string (no ``json.loads`` of the body).

Design B
  Rust emits CSV; a thin Python path builds OCSF dicts, attaches case fields /
  ``search_blob``, and serializes (today's FE CSV → Python mapper). This is the
  Grill Q1 option-B cost profile available without a separate raw-OCSF dump mode.

Output is content-free: timings, record counts, and throughput only. Placeholders
``contoso`` / ``WS-01`` only. Public / synthetic fixtures only.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from processor.parsers.mft.mft2es import _resolve_fe_mft_path
from processor.testbed.mft_action_parity import (
    CASE_NAME,
    SYSTEM_NAME,
    actions_from_csv_text,
    run_fe_mft_csv,
    run_fe_mft_ocsf_bulk,
)
from processor.testbed.mft_amplifier import (
    TARGET_50_MIB,
    ensure_amplified_mft,
    load_public_e2e_mft,
    sha256_bytes,
)
from processor.testbed.mft_backends import (
    MFT_FE_PARSER,
    mft_backend_environment,
)


@dataclass(frozen=True)
class DesignRun:
    design: str
    wall_s: float
    records: int
    dump_s: float
    map_s: float
    bytes_in: int


def _median(values: list[float]) -> float:
    return float(statistics.median(values)) if values else 0.0


def _forward_ocsf_bulk_string_actions(stream_text: str) -> tuple[int, int]:
    """Design A consumer: split lines; keep ``_source`` as a string.

    Returns ``(record_count, approx_forwarded_utf8_bytes)``.
    """
    count = 0
    total = 0
    for raw in stream_text.splitlines():
        line = raw.strip("\r")
        if not line:
            continue
        if "\t" not in line:
            raise ValueError("ocsf-bulk line missing tab separator")
        id_json, source_json = line.split("\t", 1)
        # Parse only the short id (production will do the same).
        doc_id = json.loads(id_json)
        if not isinstance(doc_id, str):
            raise ValueError("ocsf-bulk _id is not a JSON string")
        # Never json.loads the body — forward the string.
        total += len(doc_id.encode("utf-8")) + len(source_json.encode("utf-8"))
        count += 1
    return count, total


def _measure_design_a(
    dump_path: Path,
    mft_path: Path,
    *,
    threads: int,
) -> DesignRun:
    t0 = time.perf_counter()
    stdout, stderr, code = run_fe_mft_ocsf_bulk(
        dump_path,
        mft_path,
        threads=threads,
        case_name=CASE_NAME,
        system_name=SYSTEM_NAME,
    )
    dump_s = time.perf_counter() - t0
    if code != 0:
        raise RuntimeError(f"design A fe-mft ocsf-bulk exited {code}")
    t1 = time.perf_counter()
    records, _ = _forward_ocsf_bulk_string_actions(stdout)
    map_s = time.perf_counter() - t1
    wall = dump_s + map_s
    return DesignRun(
        design="A",
        wall_s=wall,
        records=records,
        dump_s=dump_s,
        map_s=map_s,
        bytes_in=mft_path.stat().st_size,
    )


def _measure_design_b(
    dump_path: Path,
    mft_path: Path,
    *,
    threads: int,
) -> DesignRun:
    t0 = time.perf_counter()
    stdout, stderr, code = run_fe_mft_csv(
        dump_path,
        mft_path,
        threads=threads,
    )
    dump_s = time.perf_counter() - t0
    if code != 0:
        raise RuntimeError(f"design B fe-mft csv exited {code}")
    t1 = time.perf_counter()
    actions = actions_from_csv_text(
        stdout,
        case_name=CASE_NAME,
        system_name=SYSTEM_NAME,
    )
    map_s = time.perf_counter() - t1
    # Touch _source the way ingest would (serialize) so B pays search_blob + dumps cost.
    for action in actions:
        src = action.get("_source")
        if isinstance(src, dict):
            json.dumps(src, ensure_ascii=False, separators=(",", ":"))
    wall = dump_s + map_s
    return DesignRun(
        design="B",
        wall_s=wall,
        records=len(actions),
        dump_s=dump_s,
        map_s=map_s,
        bytes_in=mft_path.stat().st_size,
    )


def measure_designs(
    mft_path: Path,
    *,
    dump_path: Path,
    threads: int = 1,
    repeats: int = 3,
    warmup: bool = True,
) -> dict[str, Any]:
    """Run A and B ``repeats`` times; return content-free summary."""
    size = mft_path.stat().st_size
    if warmup:
        _measure_design_a(dump_path, mft_path, threads=threads)
        _measure_design_b(dump_path, mft_path, threads=threads)

    runs_a: list[DesignRun] = []
    runs_b: list[DesignRun] = []
    for _ in range(max(1, repeats)):
        runs_a.append(_measure_design_a(dump_path, mft_path, threads=threads))
        runs_b.append(_measure_design_b(dump_path, mft_path, threads=threads))

    def pack(runs: list[DesignRun]) -> dict[str, Any]:
        walls = [r.wall_s for r in runs]
        dumps = [r.dump_s for r in runs]
        maps = [r.map_s for r in runs]
        records = runs[0].records if runs else 0
        if any(r.records != records for r in runs):
            raise RuntimeError("record count drifted across repeats")
        med_wall = _median(walls)
        return {
            "design": runs[0].design if runs else "",
            "repeats": len(runs),
            "records": records,
            "bytes_in": size,
            "wall_s_median": round(med_wall, 6),
            "dump_s_median": round(_median(dumps), 6),
            "map_s_median": round(_median(maps), 6),
            "wall_s_samples": [round(v, 6) for v in walls],
            "mib_s_median": round((size / (1024 * 1024)) / med_wall, 3) if med_wall > 0 else 0.0,
        }

    a = pack(runs_a)
    b = pack(runs_b)
    speedup = None
    if b["wall_s_median"] and a["wall_s_median"]:
        speedup = round(b["wall_s_median"] / a["wall_s_median"], 3)
    return {
        "fixture_bytes": size,
        "fixture_sha256": sha256_bytes(mft_path.read_bytes()),
        "threads": threads,
        "case_name": CASE_NAME,
        "system_name": SYSTEM_NAME,
        "A": a,
        "B": b,
        "speedup_B_over_A_wall": speedup,
        "note": (
            "A = ocsf-bulk + string forward; "
            "B = csv + Python OCSF/search_blob mapper (Grill Q1 option B cost profile). "
            "Content-free; public fixture only."
        ),
    }


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _resolve_fe_mft() -> Path:
    with mft_backend_environment(MFT_FE_PARSER):
        path = _resolve_fe_mft_path()
    if path is None or not Path(path).is_file():
        # Local release build from experiments/rust-parsers (dev / ADR measurement).
        candidate = _repo_root() / "experiments" / "rust-parsers" / "target" / "release" / "fe-mft"
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(
            "fe-mft not found (set FE_MFT_PATH / TESTBED_FE_MFT_PATH or build fe-mft)"
        )
    return Path(path)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure MFT design A vs B on an amplified public $MFT (content-free)."
    )
    parser.add_argument(
        "--target-bytes",
        type=int,
        default=TARGET_50_MIB,
        help=f"Amplified fixture size (default {TARGET_50_MIB})",
    )
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--no-warmup", action="store_true")
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Directory for amplified files (default: <repo>/.cache/mft-amplified)",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the content-free JSON summary",
    )
    args = parser.parse_args(argv)

    root = _repo_root()
    cache = args.cache_dir or (root / ".cache" / "mft-amplified")
    source = load_public_e2e_mft(root)
    mft_path = ensure_amplified_mft(
        source=source, target_size=int(args.target_bytes), cache_dir=cache
    )
    dump = _resolve_fe_mft()
    summary = measure_designs(
        mft_path,
        dump_path=dump,
        threads=max(1, int(args.threads)),
        repeats=max(1, int(args.repeats)),
        warmup=not args.no_warmup,
    )
    text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    sys.stdout.write(text)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
