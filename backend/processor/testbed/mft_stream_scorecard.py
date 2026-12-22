"""Host-side MFT stream vs CSV scorecard numbers (#339 AC5 / #354).

Runs production ``MFTParser.parse`` against an amplified public ``$MFT`` with
the dry ES sink (and optionally a real ES host) at 1 and 4 cores. Content-free
output only. Placeholders ``contoso`` / ``WS-01``.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Optional

from processor.parsers.mft.mft2es import MFTParser, clear_ocsf_bulk_probe_cache
from processor.testbed.dry_es import dry_parse_environment
from processor.testbed.mft_amplifier import (
    TARGET_50_MIB,
    ensure_amplified_mft,
    load_public_e2e_mft,
)
from processor.testbed.mft_backends import (
    MFT_CSV_PARSER,
    MFT_FE_PARSER,
    mft_backend_environment,
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _median(values: list[float]) -> float:
    return float(statistics.median(values)) if values else 0.0


def _run_once(
    *,
    label: str,
    mft_path: Path,
    out_dir: Path,
    cores: int,
    sink: str,
    es_hosts: str,
) -> dict[str, Any]:
    clear_ocsf_bulk_probe_cache()
    env_extra = {"FE_PARSER_THREADS": str(cores)}
    previous = {k: os.environ.get(k) for k in env_extra}
    try:
        os.environ.update(env_extra)
        with mft_backend_environment(label):
            if sink == "dry":
                with dry_parse_environment() as dry:
                    parser = MFTParser()
                    t0 = time.perf_counter()
                    result = parser.parse(mft_path, out_dir)
                    wall = time.perf_counter() - t0
                records = int((result.parsed_data or {}).get("total_records") or 0)
                if not result.success:
                    raise RuntimeError(result.error or f"{label} parse failed")
                return {
                    "parser": label,
                    "cores": cores,
                    "sink": sink,
                    "wall_s": wall,
                    "records": records,
                    "interchange": (result.parsed_data or {}).get("mft_interchange"),
                    "bytes_indexed": dry.records_indexed,
                }
            from unittest.mock import patch

            from processor.elasticsearch_client import create_elasticsearch_client

            es = create_elasticsearch_client(es_hosts.split(","), request_timeout=120)
            with patch(
                "processor.parsers.base_parser.elasticsearch_client_from_settings",
                return_value=es,
            ):
                parser = MFTParser()
                t0 = time.perf_counter()
                result = parser.parse(mft_path, out_dir)
                wall = time.perf_counter() - t0
            records = int((result.parsed_data or {}).get("total_records") or 0)
            if not result.success:
                raise RuntimeError(result.error or f"{label} parse failed")
            return {
                "parser": label,
                "cores": cores,
                "sink": sink,
                "wall_s": wall,
                "records": records,
                "interchange": (result.parsed_data or {}).get("mft_interchange"),
            }
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def measure(
    *,
    mft_path: Path,
    cores_list: list[int],
    repeats: int,
    sink: str,
    es_hosts: str,
    warmup: bool = True,
) -> dict[str, Any]:
    out_root = Path(".cache") / "mft-stream-scorecard"
    out_root.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for cores in cores_list:
        for label in (MFT_FE_PARSER, MFT_CSV_PARSER):
            out_dir = out_root / f"{label}-c{cores}"
            out_dir.mkdir(parents=True, exist_ok=True)
            # Case/system placeholders via folder names (extract_case_system_from_paths).
            case_dir = out_dir / "contoso" / "WS-01"
            case_dir.mkdir(parents=True, exist_ok=True)
            # Put a symlink/copy path so path_context sees contoso/WS-01.
            linked = case_dir / "$MFT"
            if linked.exists() or linked.is_symlink():
                linked.unlink()
            try:
                linked.symlink_to(mft_path.resolve())
            except OSError:
                linked.write_bytes(mft_path.read_bytes())

            if warmup:
                _run_once(
                    label=label,
                    mft_path=linked,
                    out_dir=case_dir,
                    cores=cores,
                    sink=sink,
                    es_hosts=es_hosts,
                )

            walls: list[float] = []
            last: dict[str, Any] = {}
            for _ in range(repeats):
                last = _run_once(
                    label=label,
                    mft_path=linked,
                    out_dir=case_dir,
                    cores=cores,
                    sink=sink,
                    es_hosts=es_hosts,
                )
                walls.append(float(last["wall_s"]))
            rows.append(
                {
                    **last,
                    "wall_median_s": _median(walls),
                    "wall_samples_s": [round(v, 4) for v in walls],
                }
            )

    # Speedups mft-csv / mft (higher is better for stream).
    speedups = []
    for cores in cores_list:
        stream = next(r for r in rows if r["parser"] == MFT_FE_PARSER and r["cores"] == cores)
        csv = next(r for r in rows if r["parser"] == MFT_CSV_PARSER and r["cores"] == cores)
        ratio = (
            csv["wall_median_s"] / stream["wall_median_s"] if stream["wall_median_s"] > 0 else 0.0
        )
        speedups.append(
            {
                "cores": cores,
                "sink": sink,
                "mft_wall_median_s": stream["wall_median_s"],
                "mft_csv_wall_median_s": csv["wall_median_s"],
                "speedup_csv_over_mft": round(ratio, 3),
                "mft_records": stream["records"],
                "mft_csv_records": csv["records"],
                "mft_interchange": stream.get("interchange"),
                "mft_csv_interchange": csv.get("interchange"),
            }
        )
    return {
        "fixture_bytes": mft_path.stat().st_size,
        "repeats": repeats,
        "sink": sink,
        "rows": rows,
        "speedups": speedups,
    }


def format_table(report: dict[str, Any]) -> str:
    lines = [
        f"Sink: `{report['sink']}` · fixture {report['fixture_bytes']} bytes · "
        f"repeats={report['repeats']} (median) · placeholders contoso / WS-01",
        "",
        "| Cores | mft wall (s) | mft-csv wall (s) | Speedup (csv÷mft) | Records mft / mft-csv |",
        "| ---: | ---: | ---: | ---: | --- |",
    ]
    for s in report["speedups"]:
        lines.append(
            f"| {s['cores']} | {s['mft_wall_median_s']:.3f} | {s['mft_csv_wall_median_s']:.3f} | "
            f"**{s['speedup_csv_over_mft']:.2f}×** | {s['mft_records']} / {s['mft_csv_records']} |"
        )
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cores", default="1,4")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--sink", choices=("dry", "es-local"), default="dry")
    parser.add_argument(
        "--es-hosts",
        default=os.environ.get("ELASTICSEARCH_HOSTS", "http://127.0.0.1:9200"),
    )
    parser.add_argument("--target-bytes", type=int, default=TARGET_50_MIB)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-warmup", action="store_true")
    args = parser.parse_args(argv)

    cores_list = [int(x) for x in args.cores.split(",") if x.strip()]
    root = _repo_root()
    raw = load_public_e2e_mft(root)
    mft_path = ensure_amplified_mft(
        source=raw,
        target_size=args.target_bytes,
        cache_dir=root / ".cache" / "mft-amplified",
    )

    # Ensure fe-mft is findable for both labels.
    bin_env = os.environ.get("FE_MFT_PATH", "").strip()
    if not bin_env:
        candidate = root / "experiments" / "rust-parsers" / "target" / "release" / "fe-mft"
        if candidate.is_file():
            os.environ["FE_MFT_PATH"] = str(candidate)
            os.environ.setdefault("TESTBED_FE_MFT_PATH", str(candidate))

    report = measure(
        mft_path=mft_path,
        cores_list=cores_list,
        repeats=args.repeats,
        sink=args.sink,
        es_hosts=args.es_hosts,
        warmup=not args.no_warmup,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_table(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
