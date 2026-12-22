"""Public-sample stage-split MFT speed check for the perf gate (#437 / #432).

Reports content-free MiB/s for:

* **rust_only** — ``fe-mft -o ocsf-bulk`` to ``/dev/null``
* **pipe** — Rust → pipe → Python line read (no body ``json.loads``)
* **full_dry** — production ``MFTParser`` through the dry ES sink

FE stages run at 1 / 2 / 4 cores (``--threads`` + ``FE_PARSER_THREADS``).
Sample: amplified public ``$MFT`` from ``processor.testbed.mft_amplifier``
(plus optional raw public e2e ``$MFT``). Samples are never committed.

Results land under ``testbed-results/runs/<stamp>_mft-stage-speed_<sha>/`` so
they can join #427's dated history (see docs/testbed/README.md).

CLI exits non-zero when ``pass_fail`` is ``fail``.

Placeholders only: ``contoso`` / ``WS-01``. No client data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from processor.parsers.mft.mft2es import (
    MFTParser,
    _resolve_fe_mft_path,
    clear_ocsf_bulk_probe_cache,
)
from processor.parsers.search_blob import SEARCH_BLOB_MAX_BYTES
from processor.testbed.dry_es import dry_parse_environment
from processor.testbed.mft_action_parity import CASE_NAME, SYSTEM_NAME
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

DEFAULT_CORES = (1, 2, 4)
DEFAULT_REPEATS = 3
STAGE_RUST_ONLY = "rust_only"
STAGE_PIPE = "pipe"
STAGE_FULL_DRY = "full_dry"
FE_STAGES = (STAGE_RUST_ONLY, STAGE_PIPE, STAGE_FULL_DRY)
RESULT_JSON = "mft-stage-speed.json"
RESULT_MD = "mft-stage-speed.md"
INDEX_JSONL = "index.jsonl"
RUNS_SUBDIR = "runs"
KIND_SLUG = "mft-stage-speed"


@dataclass(frozen=True)
class StageSample:
    stage: str
    cores: int
    wall_s: float
    records: int
    bytes_in: int


def _repo_root() -> Path:
    from processor.fe_env import fe_env

    env = fe_env("FE_REPO_ROOT").strip()
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3]


def _median(values: list[float]) -> float:
    return float(statistics.median(values)) if values else 0.0


def _stdev(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    return float(statistics.stdev(values))


def _mib_s(bytes_in: int, wall_s: float) -> float:
    if wall_s <= 0:
        return 0.0
    return (bytes_in / (1024 * 1024)) / wall_s


def _variance_note(samples: list[float], median: float) -> dict[str, float]:
    """Content-free stability summary for a repeat series."""
    if not samples:
        return {
            "n": 0.0,
            "min_s": 0.0,
            "max_s": 0.0,
            "stdev_s": 0.0,
            "rel_stdev": 0.0,
        }
    stdev = _stdev(samples)
    rel = (stdev / median) if median > 0 else 0.0
    return {
        "n": float(len(samples)),
        "min_s": round(min(samples), 6),
        "max_s": round(max(samples), 6),
        "stdev_s": round(stdev, 6),
        "rel_stdev": round(rel, 6),
    }


def _git_short_sha(repo_root: Path) -> str:
    env = os.environ.get("GIT_SHA", "").strip()
    if env:
        return env[:12]
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()[:12]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "nogit"


def resolve_fe_dump(repo_root: Path | None = None) -> Path:
    root = repo_root or _repo_root()
    with mft_backend_environment(MFT_FE_PARSER):
        path = _resolve_fe_mft_path()
    if path is not None and Path(path).is_file():
        return Path(path)
    env = os.environ.get("FE_MFT_PATH", "").strip()
    if env and Path(env).is_file():
        return Path(env)
    candidate = root / "experiments" / "rust-parsers" / "target" / "release" / "fe-mft"
    if candidate.is_file():
        return candidate
    raise FileNotFoundError(
        "fe-mft not found (set FE_MFT_PATH or build experiments/rust-parsers fe-mft)"
    )


def _ocsf_bulk_cmd(
    fe_mft_path: Path,
    mft_path: Path,
    *,
    threads: int,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
) -> list[str]:
    return [
        str(fe_mft_path),
        "-o",
        "ocsf-bulk",
        "--case",
        case_name,
        "--system",
        system_name,
        "--search-blob-max-bytes",
        str(SEARCH_BLOB_MAX_BYTES),
        "--threads",
        str(threads),
        str(mft_path),
    ]


def _chmod_bin(bin_path: Path) -> None:
    try:
        os.chmod(bin_path, 0o755)
    except OSError:
        pass


def measure_rust_only(
    bin_path: Path,
    mft_path: Path,
    *,
    threads: int,
    timeout_s: int = 3600,
) -> StageSample:
    """FE ``fe-mft -o ocsf-bulk`` with stdout discarded (``/dev/null``)."""
    _chmod_bin(bin_path)
    cmd = _ocsf_bulk_cmd(bin_path, mft_path, threads=threads)
    t0 = time.perf_counter()
    with open(os.devnull, "wb") as sink:
        proc = subprocess.run(
            cmd,
            stdout=sink,
            stderr=subprocess.PIPE,
            timeout=timeout_s,
            check=False,
        )
    wall = time.perf_counter() - t0
    if proc.returncode != 0:
        err = (proc.stderr or b"").decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"rust_only fe-mft exited {proc.returncode}: {err}")
    return StageSample(
        stage=STAGE_RUST_ONLY,
        cores=threads,
        wall_s=wall,
        records=0,  # stdout discarded; MiB/s uses input bytes
        bytes_in=mft_path.stat().st_size,
    )


def measure_pipe(
    bin_path: Path,
    mft_path: Path,
    *,
    threads: int,
    timeout_s: int = 3600,
) -> StageSample:
    """Rust → OS pipe → Python line read (count only; no body JSON parse)."""
    _chmod_bin(bin_path)
    cmd = _ocsf_bulk_cmd(bin_path, mft_path, threads=threads)
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdout is not None
    records = 0
    try:
        for raw in proc.stdout:
            line = raw.strip("\r\n")
            if not line:
                continue
            # Touch the tab split the way production/pipe consumers do; do not
            # json.loads the body (that is the pipe-stage ceiling under test).
            if "\t" not in line:
                raise RuntimeError("pipe stage: ocsf-bulk line missing tab separator")
            _id_json, _source = line.split("\t", 1)
            records += 1
        deadline = time.monotonic() + timeout_s
        while proc.poll() is None:
            if time.monotonic() > deadline:
                proc.kill()
                raise TimeoutError(f"pipe stage exceeded {timeout_s}s")
            time.sleep(0.01)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
    wall = time.perf_counter() - t0
    if proc.returncode != 0:
        err = ""
        if proc.stderr is not None:
            try:
                err = proc.stderr.read() or ""
            except OSError:
                err = ""
        raise RuntimeError(f"pipe fe-mft exited {proc.returncode}: {err[:400]}")
    return StageSample(
        stage=STAGE_PIPE,
        cores=threads,
        wall_s=wall,
        records=records,
        bytes_in=mft_path.stat().st_size,
    )


def _prepare_case_tree(work_root: Path, mft_path: Path) -> tuple[Path, Path]:
    """``contoso/WS-01/$MFT`` layout so path_context stays placeholder-only."""
    case_dir = work_root / CASE_NAME / SYSTEM_NAME
    case_dir.mkdir(parents=True, exist_ok=True)
    linked = case_dir / "$MFT"
    if linked.exists() or linked.is_symlink():
        linked.unlink()
    try:
        linked.symlink_to(mft_path.resolve())
    except OSError:
        linked.write_bytes(mft_path.read_bytes())
    return case_dir, linked


def measure_full_dry(
    mft_path: Path,
    *,
    cores: int,
    work_root: Path,
    label: str = MFT_FE_PARSER,
) -> StageSample:
    """Full parser path through the dry ES sink."""
    clear_ocsf_bulk_probe_cache()
    case_dir, linked = _prepare_case_tree(work_root / f"{label}-c{cores}", mft_path)
    env_extra = {"FE_PARSER_THREADS": str(cores)}
    previous = {k: os.environ.get(k) for k in env_extra}
    try:
        os.environ.update(env_extra)
        with mft_backend_environment(label):
            with dry_parse_environment():
                parser = MFTParser()
                t0 = time.perf_counter()
                result = parser.parse(linked, case_dir)
                wall = time.perf_counter() - t0
        if not result.success:
            raise RuntimeError(result.error or f"{label} dry parse failed")
        records = int((result.parsed_data or {}).get("total_records") or 0)
        return StageSample(
            stage=STAGE_FULL_DRY,
            cores=cores,
            wall_s=wall,
            records=records,
            bytes_in=mft_path.stat().st_size,
        )
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _pack_stage_runs(runs: list[StageSample]) -> dict[str, Any]:
    if not runs:
        raise ValueError("no stage runs to pack")
    walls = [r.wall_s for r in runs]
    records = runs[0].records
    # rust_only discards stdout so records stay 0; other stages must be stable.
    if runs[0].stage != STAGE_RUST_ONLY and any(r.records != records for r in runs):
        raise RuntimeError(
            f"record count drifted for {runs[0].stage}@{runs[0].cores}: {[r.records for r in runs]}"
        )
    med = _median(walls)
    size = runs[0].bytes_in
    return {
        "stage": runs[0].stage,
        "cores": runs[0].cores,
        "repeats": len(runs),
        "records": records,
        "bytes_in": size,
        "wall_s_median": round(med, 6),
        "wall_s_samples": [round(v, 6) for v in walls],
        "variance": _variance_note(walls, med),
        "mib_s_median": round(_mib_s(size, med), 3),
    }


def allocate_run_dir(
    results_root: Path,
    *,
    when: datetime | None = None,
    git_sha: str = "nogit",
) -> Path:
    """Create ``runs/<YYYY-MM-DD_HHMMSS>_mft-stage-speed_<sha>/`` (#427-shaped).

    Timestamp is **local host time** at allocation. Collision → ``-2``, ``-3``, …
    Never overwrites an existing folder.
    """
    stamp = (when or datetime.now()).strftime("%Y-%m-%d_%H%M%S")
    runs = results_root / RUNS_SUBDIR
    runs.mkdir(parents=True, exist_ok=True)
    base = f"{stamp}_{KIND_SLUG}_{git_sha}"
    candidate = runs / base
    if not candidate.exists():
        candidate.mkdir(parents=True, exist_ok=False)
        return candidate
    suffix = 2
    while True:
        alt = runs / f"{base}-{suffix}"
        if not alt.exists():
            alt.mkdir(parents=True, exist_ok=False)
            return alt
        suffix += 1
        if suffix > 1000:
            raise RuntimeError("could not allocate unique stage-speed run folder")


def point_latest(results_root: Path, run_dir: Path) -> Path:
    """Update ``latest`` symlink (or ``latest.txt`` fallback) to ``run_dir``."""
    results_root.mkdir(parents=True, exist_ok=True)
    rel = os.path.relpath(run_dir, results_root)
    link = results_root / "latest"
    try:
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(rel)
        return link
    except OSError:
        pointer = results_root / "latest.txt"
        pointer.write_text(rel + "\n", encoding="utf-8")
        return pointer


def append_index_row(results_root: Path, row: dict[str, Any]) -> Path:
    """Append one content-free JSONL row (crash-safe: one line, then flush)."""
    results_root.mkdir(parents=True, exist_ok=True)
    path = results_root / INDEX_JSONL
    line = json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())
    return path


def _basename_or_none(path: Path | str | None) -> str | None:
    if path is None:
        return None
    return Path(path).name


def public_fixtures_fingerprint(fixtures: list[dict[str, Any]]) -> str:
    """Content-free corpus fingerprint from public fixture digests (#427 column)."""
    parts: list[str] = []
    for fixture in fixtures:
        digest = str(fixture.get("sha256") or "")
        label = str(fixture.get("label") or "")
        parts.append(f"{label}:{digest}")
    blob = "|".join(parts).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16] if parts else ("0" * 16)


def is_expected_stage_skip(row: dict[str, Any]) -> bool:
    """Any skipped stage row counts as a failure."""
    return False


def stage_rows_pass_fail(fixtures: list[dict[str, Any]]) -> tuple[str, int, int]:
    """Return ``(pass|fail, files, failed)`` for the #427-shaped index row.

    ``failed`` counts incomplete stages and any skipped rows.
    """
    files = len(fixtures)
    failed = 0
    for fixture in fixtures:
        for row in fixture.get("stages") or []:
            if row.get("skipped") or "mib_s_median" not in row:
                failed += 1
    status = "fail" if failed else "pass"
    return status, files, failed


def content_free_report(report: dict[str, Any]) -> dict[str, Any]:
    """Drop host-local absolute paths; keep counts / timings / basenames only."""
    out = dict(report)
    if "fe_mft_bin" in out:
        out["fe_mft_bin"] = _basename_or_none(out.get("fe_mft_bin"))
    out.pop("results_json", None)
    out.pop("results_md", None)
    return out


def format_markdown(report: dict[str, Any]) -> str:
    """Human-readable stage-split table (counts / timings only)."""
    lines = [
        f"# MFT stage-split speed ({KIND_SLUG})",
        "",
        f"- generated_at_local: `{report.get('generated_at_local')}`",
        f"- git_sha: `{report.get('git_sha')}`",
        f"- repeats: {report.get('repeats')} (median; variance in JSON)",
        f"- cores: {report.get('cores')}",
        f"- placeholders: `{CASE_NAME}` / `{SYSTEM_NAME}`",
        "",
        "## How to read the stage split",
        "",
        "| Stage | What it measures |",
        "| --- | --- |",
        "| `rust_only` | FE `fe-mft -o ocsf-bulk` writing to `/dev/null` "
        "(Rust decode + OCSF serialize ceiling). |",
        "| `pipe` | Same stream through an OS pipe into a Python loop that "
        "only splits lines / counts them (adds pipe + GIL line-read cost). |",
        "| `full_dry` | Production `MFTParser` FE path into the dry ES sink "
        "(consumer + dry indexing on top of the pipe). |",
        "",
        "MiB/s uses **input** `$MFT` bytes ÷ median wall seconds. Higher is better. "
        "MACB still emits one OCSF record per timestamp (3–6 per entry) — unchanged.",
        "",
    ]
    for fixture in report.get("fixtures") or []:
        label = fixture.get("label")
        lines.append(
            f"## Fixture `{label}` ({fixture.get('bytes_in')} bytes, "
            f"sha256 `{str(fixture.get('sha256') or '')[:16]}…`)"
        )
        lines.append("")
        lines.append("| Stage | Cores | MiB/s (median) | Wall s (median) | Records | rel_stdev |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
        for row in fixture.get("stages") or []:
            var = row.get("variance") or {}
            lines.append(
                f"| `{row['stage']}` | {row['cores']} | {row['mib_s_median']:.3f} | "
                f"{row['wall_s_median']:.4f} | {row['records']} | "
                f"{float(var.get('rel_stdev') or 0):.4f} |"
            )
        lines.append("")
    lines.append("Content-free output only. Public / amplified samples; never commit sample bytes.")
    lines.append("")
    return "\n".join(lines)


def measure_fixture(
    *,
    label: str,
    mft_path: Path,
    bin_path: Path,
    work_root: Path,
    cores_list: list[int],
    repeats: int,
    warmup: bool,
) -> dict[str, Any]:
    """Run the stage matrix on one public fixture; return content-free pack."""
    size = mft_path.stat().st_size
    digest = sha256_bytes(mft_path.read_bytes())
    stage_rows: list[dict[str, Any]] = []

    def _repeat(stage: str, cores: int, fn) -> None:
        if warmup:
            fn()
        runs: list[StageSample] = []
        for _ in range(max(1, repeats)):
            runs.append(fn())
        packed = _pack_stage_runs(runs)
        assert packed["stage"] == stage
        assert packed["cores"] == cores
        stage_rows.append(packed)

    for cores in cores_list:
        _repeat(
            STAGE_RUST_ONLY,
            cores,
            lambda c=cores: measure_rust_only(bin_path, mft_path, threads=c),
        )
        _repeat(
            STAGE_PIPE,
            cores,
            lambda c=cores: measure_pipe(bin_path, mft_path, threads=c),
        )
        _repeat(
            STAGE_FULL_DRY,
            cores,
            lambda c=cores: measure_full_dry(
                mft_path, cores=c, work_root=work_root, label=MFT_FE_PARSER
            ),
        )

    return {
        "label": label,
        "bytes_in": size,
        "sha256": digest,
        "stages": stage_rows,
    }


def run_check(
    *,
    repo_root: Path | None = None,
    results_root: Path | None = None,
    amplified_cache_dir: Path | None = None,
    work_root: Path | None = None,
    target_bytes: int = TARGET_50_MIB,
    cores_list: list[int] | None = None,
    repeats: int = DEFAULT_REPEATS,
    warmup: bool = True,
    include_amplified: bool = True,
    write_results: bool = True,
) -> dict[str, Any]:
    """Execute the public stage-split check and optionally persist dated results."""
    root = repo_root or _repo_root()
    cores = list(cores_list or DEFAULT_CORES)
    bin_path = resolve_fe_dump(root)

    os.environ.setdefault("FE_MFT_PATH", str(bin_path))
    os.environ.setdefault("TESTBED_FE_MFT_PATH", str(bin_path))

    amp_cache = amplified_cache_dir or (root / ".cache" / "mft-amplified")
    work = work_root or (root / ".cache" / "mft-stage-speed" / "work")
    work.mkdir(parents=True, exist_ok=True)

    fixtures: list[dict[str, Any]] = []
    if include_amplified:
        source = load_public_e2e_mft(root)
        amp = ensure_amplified_mft(
            source=source, target_size=int(target_bytes), cache_dir=amp_cache
        )
        fixtures.append(
            measure_fixture(
                label=f"amplified-public-e2e-{int(target_bytes)}",
                mft_path=amp,
                bin_path=bin_path,
                work_root=work / "amplified",
                cores_list=cores,
                repeats=repeats,
                warmup=warmup,
            )
        )

    now = datetime.now().astimezone()
    sha = _git_short_sha(root)
    corpus_fp = public_fixtures_fingerprint(fixtures)
    status, files_n, failed_n = stage_rows_pass_fail(fixtures)
    report: dict[str, Any] = {
        "kind": KIND_SLUG,
        "issue": 437,
        "parent_issue": 432,
        "generated_at_local": now.isoformat(timespec="seconds"),
        "git_sha": sha,
        # Basenames only — never absolute host paths in persisted results.
        "fe_mft_bin": _basename_or_none(bin_path),
        "cores": cores,
        "repeats": max(1, repeats),
        "warmup": warmup,
        "target_bytes": int(target_bytes),
        "sink": "dry",
        "corpus_fingerprint": corpus_fp,
        "pass_fail": status,
        "case_name": CASE_NAME,
        "system_name": SYSTEM_NAME,
        "fixtures": fixtures,
        "note": (
            "Content-free stage-split MFT speed check (#437). "
            "Fits beside the future #412 parser-bench gate; does not change #412. "
            "Dated runs/ layout matches the #427 history shape (see docs)."
        ),
        "macb_policy": (
            "One OCSF record per MACB timestamp (3–6 per entry) remains required; "
            "this check does not merge timestamps."
        ),
    }

    if write_results:
        out_root = results_root or Path(
            os.environ.get("TESTBED_RESULTS_DIR", str(root / "testbed-results"))
        )
        run_dir = allocate_run_dir(out_root, when=now.replace(tzinfo=None), git_sha=sha)
        try:
            report["run_dir"] = str(run_dir.relative_to(out_root))
        except ValueError:
            report["run_dir"] = str(run_dir)
        json_path = run_dir / RESULT_JSON
        md_path = run_dir / RESULT_MD
        disk_report = content_free_report(report)
        text = json.dumps(disk_report, indent=2, sort_keys=True) + "\n"
        json_path.write_text(text, encoding="utf-8")
        md_path.write_text(format_markdown(disk_report), encoding="utf-8")
        point_latest(out_root, run_dir)
        # #427 index columns: timestamp, sink, cores, repeats, limit, git sha,
        # corpus fingerprint, files, failed, pass/fail, folder. Stage-speed has
        # no --limit; leave limit null. kind distinguishes from full testbed rows.
        append_index_row(
            out_root,
            {
                "kind": KIND_SLUG,
                "timestamp_local": report["generated_at_local"],
                "sink": "dry",
                "cores": cores,
                "repeats": max(1, repeats),
                "limit": None,
                "git_sha": sha,
                "corpus_fingerprint": corpus_fp,
                "files": files_n,
                "failed": failed_n,
                "pass_fail": status,
                "folder": report["run_dir"],
                "target_bytes": int(target_bytes),
            },
        )
        # Absolute result paths stay on the in-memory return only (caller/debug).
        report["results_json"] = str(json_path)
        report["results_md"] = str(md_path)

    return report


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Public-sample stage-split MFT speed check (#437): "
            "rust_only / pipe / full_dry @ 1,2,4 cores."
        )
    )
    parser.add_argument(
        "--cores",
        default="1,2,4",
        help="Comma-separated FE core counts (default 1,2,4)",
    )
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--no-warmup", action="store_true")
    parser.add_argument(
        "--target-bytes",
        type=int,
        default=TARGET_50_MIB,
        help=f"Amplified fixture size (default {TARGET_50_MIB})",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=None,
        help="Results root (default TESTBED_RESULTS_DIR or ./testbed-results)",
    )
    parser.add_argument(
        "--amplified-cache-dir",
        type=Path,
        default=None,
        help="Cache for amplified public $MFT",
    )
    parser.add_argument("--skip-amplified", action="store_true")
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Print JSON only; do not write dated results",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Print markdown table to stdout instead of JSON",
    )
    args = parser.parse_args(argv)

    cores_list = [int(x) for x in str(args.cores).split(",") if x.strip()]
    if not cores_list:
        cores_list = list(DEFAULT_CORES)

    report = run_check(
        results_root=args.results_dir,
        amplified_cache_dir=args.amplified_cache_dir,
        target_bytes=int(args.target_bytes),
        cores_list=cores_list,
        repeats=max(1, int(args.repeats)),
        warmup=not args.no_warmup,
        include_amplified=not args.skip_amplified,
        write_results=not args.no_write,
    )
    if args.markdown:
        sys.stdout.write(format_markdown(content_free_report(report)))
    else:
        sys.stdout.write(json.dumps(content_free_report(report), indent=2, sort_keys=True) + "\n")
    # Non-zero when any incomplete / unexpected-skip stage failed the check.
    return 1 if str(report.get("pass_fail") or "") == "fail" else 0


if __name__ == "__main__":
    raise SystemExit(main())
