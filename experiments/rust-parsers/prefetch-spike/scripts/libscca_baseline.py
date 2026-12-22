#!/usr/bin/env python3
"""Dump libscca/pyscca fields that Find Evil Core prefetch record_to_ocsf uses.

Mirrors production field extraction in backend/processor/parsers/prefetch/prefetch.py
as closely as practical. Comparison-only; not used by production.

Requires libscca-python (production pin: libscca-python==20260527).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from typing import Any

try:
    import pyscca
except ImportError:
    print(
        json.dumps(
            {
                "status": "unsupported",
                "reader": "libscca",
                "error": (
                    "pyscca import failed; install libscca-python==20260527 "
                    "(production pin) for the baseline"
                ),
            }
        )
    )
    sys.exit(0)


FILETIME_EPOCH_DIFF = 116444736000000000  # 100ns intervals 1601→1970


def filetime_to_utc_seconds(filetime: int) -> str:
    """Correct UTC second-truncated string from a Windows FILETIME integer."""
    if filetime <= 0:
        return "N/A"
    unix = (filetime - FILETIME_EPOCH_DIFF) / 10_000_000
    dt = datetime.fromtimestamp(unix, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def filetime_to_utc_raw(filetime: int) -> str:
    if filetime <= 0:
        return "N/A"
    unix = (filetime - FILETIME_EPOCH_DIFF) / 10_000_000
    dt = datetime.fromtimestamp(unix, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def extract(path: str, sample_id: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        scca = pyscca.open(path)
    except Exception as exc:  # noqa: BLE001 — surface as unsupported/mismatch input
        return {
            "status": "unsupported",
            "reader": "libscca",
            "sample_id": sample_id,
            "path": path,
            "error": str(exc),
            "parse_wall_seconds": time.perf_counter() - t0,
        }

    # Production prefetch.py loops range(8) with no try/except. On format 23
    # (Win7) libscca 20260527 raises OSError for indices past the last-run
    # array, so production parse_file aborts for those samples. This harness
    # catches that only so Win7 fields can still be dumped for an informational
    # table — it is NOT production behaviour. The eval report excludes Win7
    # from the OCSF-identical switch gate for that reason.
    last_run_filetimes: list[int] = []
    last_run_times_seconds: list[str] = []
    last_run_times_raw: list[str] = []
    last_run_times_production: list[str] = []
    production_last_run_loop_raises = False
    production_last_run_raise_indices: list[int] = []
    for idx in range(8):
        try:
            as_int = scca.get_last_run_time_as_integer(idx)
        except OSError:
            production_last_run_loop_raises = True
            production_last_run_raise_indices.append(idx)
            last_run_times_seconds.append("N/A")
            last_run_times_raw.append("N/A")
            last_run_times_production.append("N/A")
            continue
        if as_int > 0:
            last_run_filetimes.append(int(as_int))
            dt = scca.get_last_run_time(idx)
            # Production: strftime seconds only (drops sub-seconds).
            last_run_times_production.append(dt.strftime("%Y-%m-%d %H:%M:%S"))
            last_run_times_seconds.append(filetime_to_utc_seconds(int(as_int)))
            last_run_times_raw.append(filetime_to_utc_raw(int(as_int)))
        else:
            last_run_times_seconds.append("N/A")
            last_run_times_raw.append("N/A")
            last_run_times_production.append("N/A")

    loaded = [str(scca.get_filename(i)) for i in range(scca.number_of_filenames)]
    metrics: list[str] = []
    for i in range(scca.number_of_file_metrics_entries):
        metric = scca.get_file_metrics_entry(i)
        metrics.append(str(metric.filename))

    volumes: list[dict[str, Any]] = []
    for i in range(scca.number_of_volumes):
        vol = scca.get_volume_information(i)
        # Prefer FILETIME integer when the binding exposes it; else derive from datetime.
        creation_ft = None
        for attr in ("creation_time_as_integer", "get_creation_time_as_integer"):
            if hasattr(vol, attr):
                val = getattr(vol, attr)
                creation_ft = int(val() if callable(val) else val)
                break
        creation_dt = vol.creation_time
        if creation_ft is None and creation_dt is not None:
            # Naive datetime from libscca is UTC for these public samples.
            if creation_dt.tzinfo is None:
                creation_dt = creation_dt.replace(tzinfo=timezone.utc)
            creation_ft = int(creation_dt.timestamp() * 10_000_000) + FILETIME_EPOCH_DIFF
        volumes.append(
            {
                "index": i,
                "device_path": str(vol.device_path),
                "serial_number": format(vol.serial_number, "x").upper(),
                "creation_filetime": creation_ft,
                "creation_time_seconds": creation_dt.strftime("%Y-%m-%d %H:%M:%S")
                if creation_dt
                else "N/A",
                "creation_time_raw": creation_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
                if creation_dt
                else "N/A",
                "creation_time_production": creation_dt.strftime("%Y-%m-%d %H:%M:%S")
                if creation_dt
                else "N/A",
            }
        )

    wall = time.perf_counter() - t0
    return {
        "status": "ok",
        "reader": "libscca",
        "sample_id": sample_id,
        "path": path,
        "artifact_name": path.rsplit("/", 1)[-1],
        "executable_name": str(scca.executable_filename),
        "prefetch_hash": format(scca.prefetch_hash, "x").upper(),
        "format_version": int(scca.format_version),
        "run_count": str(scca.run_count),
        "last_run_filetimes": last_run_filetimes,
        "last_run_times_seconds": last_run_times_seconds,
        "last_run_times_raw": last_run_times_raw,
        "last_run_times_production": last_run_times_production,
        "production_last_run_loop_raises": production_last_run_loop_raises,
        "production_last_run_raise_indices": production_last_run_raise_indices,
        "loaded_files": loaded,
        "file_metrics_filenames": metrics,
        "volumes": volumes,
        "error": None,
        "parse_wall_seconds": wall,
        "libscca_version": pyscca.get_version(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="Path to a .pf file")
    parser.add_argument("sample_id", nargs="?", default=None)
    args = parser.parse_args()
    sample_id = args.sample_id or args.path.rsplit("/", 1)[-1]
    print(json.dumps(extract(args.path, sample_id), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
