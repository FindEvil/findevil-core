"""EVTX bulk-action stream parity harness (#364 E3 / #558).

Compares ordered Elasticsearch bulk actions at the same seam as production:
``fe-evtx`` JSONL (today) or future ``ocsf-bulk`` vs the Python oracle
(JSONL → ``EVTXParser._iter_actions_from_jsonl``).

Step 1 proves the harness with Python-vs-Python on in-repo inputs. When Rust
emits ``ocsf-bulk``, use ``python_vs_stream_parity`` the same way as MFT.

Public / synthetic samples only (``contoso``, ``WS-01``). No client data.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence

from processor.fe_env import fe_env
from processor.parsers.evtx import tier1_fixtures as _tier1
from processor.parsers.evtx.evtx import EVTXParser, _resolve_fe_evtx_path
from processor.testbed.mft_action_parity import (
    ActionStream,
    ParityMismatch,
    ParityResult,
    compare_action_streams,
    result_to_dict,
)

CASE_NAME = "contoso"
SYSTEM_NAME = "WS-01"

# Fixed ingest for byte-identical ``search_blob`` during parity (#364 Q3).
PARITY_INGEST_ISO = "2024-01-02T03:04:05+00:00"


def parity_required() -> bool:
    return os.environ.get("EVTX_PARITY_REQUIRED", "").strip() == "1"


def repo_root() -> Path:
    env = fe_env("FE_REPO_ROOT").strip()
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    candidate = here.parents[3]
    if (candidate / "experiments").is_dir() or (
        candidate / "frontend" / "findevilanalyzer"
    ).exists():
        return candidate
    return candidate


def public_evtx_zip() -> Path:
    env = os.environ.get("EVTX_PUBLIC_ZIP", "").strip()
    if env:
        return Path(env)
    return (
        repo_root() / "frontend" / "findevilanalyzer" / "e2e" / "fixtures" / "public-evtx-mft.zip"
    )


@contextmanager
def parity_ingest_env() -> Iterator[None]:
    """Pin ``FE_EVTX_PARITY_INGEST_TIME`` for deterministic ``search_blob``."""
    key = "FE_EVTX_PARITY_INGEST_TIME"
    previous = os.environ.get(key)
    os.environ[key] = PARITY_INGEST_ISO
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = previous


def resolve_fe_evtx() -> Optional[Path]:
    env = os.environ.get("FE_EVTX_PATH", "").strip()
    if env and Path(env).is_file():
        return Path(env)
    try:
        candidate = _resolve_fe_evtx_path()
        if candidate.is_file():
            return candidate
    except Exception:  # noqa: BLE001
        pass
    release = repo_root() / "experiments" / "rust-parsers" / "target" / "release" / "fe-evtx"
    if release.is_file():
        return release
    image = Path("/usr/local/bin/fe-evtx")
    if image.is_file():
        return image
    return None


def require_fe_evtx() -> Path:
    path = resolve_fe_evtx()
    if path is not None:
        return path
    msg = (
        "fe-evtx binary not found (set FE_EVTX_PATH or install /usr/local/bin/fe-evtx). "
        "Parity harness cannot run."
    )
    if parity_required():
        raise FileNotFoundError(f"{msg} (EVTX_PARITY_REQUIRED=1)")
    raise FileNotFoundError(msg)


def fe_evtx_supports_ocsf_bulk(bin_path: Path) -> bool:
    try:
        proc = subprocess.run(
            [str(bin_path), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    blob = (proc.stdout or "") + (proc.stderr or "")
    return "ocsf-bulk" in blob


def run_fe_evtx_jsonl(
    bin_path: Path,
    evtx_path: Path,
    *,
    threads: int = 1,
    timeout_s: int = 3600,
) -> tuple[str, str, int]:
    # Match production ``EVTXParser.parse`` dump argv (microsecond timestamps).
    cmd = [
        str(bin_path),
        "--no-confirm-overwrite",
        "--separate-json-attributes",
        "-o",
        "jsonl",
        "--threads",
        str(threads),
        str(evtx_path),
    ]
    try:
        os.chmod(bin_path, 0o755)
    except OSError:
        pass
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )
    return proc.stdout or "", proc.stderr or "", int(proc.returncode)


def run_fe_evtx_ocsf_bulk(
    bin_path: Path,
    evtx_path: Path,
    *,
    threads: int = 1,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    timeout_s: int = 3600,
) -> tuple[str, str, int]:
    cmd = [
        str(bin_path),
        "--no-confirm-overwrite",
        "--separate-json-attributes",
        "-o",
        "ocsf-bulk",
        "--case",
        case_name,
        "--system",
        system_name,
        "--threads",
        str(threads),
        str(evtx_path),
    ]
    try:
        os.chmod(bin_path, 0o755)
    except OSError:
        pass
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )
    return proc.stdout or "", proc.stderr or "", int(proc.returncode)


def actions_from_jsonl_text(
    jsonl: str,
    *,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
) -> list[dict[str, Any]]:
    """Python oracle: JSONL → bulk actions (same path as production ingest)."""
    parser = EVTXParser()
    hostname_6011: list[dict[str, Any]] = []
    with parity_ingest_env():
        return list(parser._iter_actions_from_jsonl(jsonl, case_name, system_name, hostname_6011))


def actions_from_ocsf_bulk_text(stream_text: str) -> list[dict[str, Any]]:
    """Parse ``ocsf-bulk`` stdout into bulk actions for parity comparison."""
    actions: list[dict[str, Any]] = []
    for line_no, raw in enumerate(stream_text.splitlines(), start=1):
        line = raw.strip("\r")
        if not line:
            continue
        if "\t" not in line:
            raise ValueError(f"ocsf-bulk line {line_no}: missing tab separator")
        id_json, source_json = line.split("\t", 1)
        doc_id = json.loads(id_json)
        if not isinstance(doc_id, str):
            raise ValueError(f"ocsf-bulk line {line_no}: _id is not a JSON string")
        source = json.loads(source_json)
        if not isinstance(source, dict):
            raise ValueError(f"ocsf-bulk line {line_no}: _source is not a JSON object")
        actions.append(
            {
                "_index": EVTXParser.INDEX_NAME,
                "_id": doc_id,
                "_source": source,
            }
        )
    return actions


def collect_python_action_stream_from_jsonl(
    jsonl: str,
    *,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
) -> ActionStream:
    try:
        actions = actions_from_jsonl_text(jsonl, case_name=case_name, system_name=system_name)
    except (ValueError, json.JSONDecodeError) as exc:
        return ActionStream(exit_code=1, actions=[], stderr_bytes=len(str(exc)))
    return ActionStream(exit_code=0, actions=actions)


def collect_python_action_stream_from_evtx(
    evtx_path: Path,
    *,
    threads: int = 1,
    dump_path: Optional[Path] = None,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
) -> ActionStream:
    dump = dump_path or require_fe_evtx()
    stdout, stderr, code = run_fe_evtx_jsonl(dump, evtx_path, threads=threads)
    if code != 0:
        return ActionStream(exit_code=code, actions=[], stderr_bytes=len(stderr.encode("utf-8")))
    stream = collect_python_action_stream_from_jsonl(
        stdout, case_name=case_name, system_name=system_name
    )
    stream.stderr_bytes = len(stderr.encode("utf-8"))
    return stream


def collect_stream_action_stream(
    evtx_path: Path,
    *,
    threads: int = 1,
    dump_path: Optional[Path] = None,
) -> ActionStream:
    """Run FE ``ocsf-bulk`` when the binary advertises the mode."""
    dump = dump_path or require_fe_evtx()
    if not fe_evtx_supports_ocsf_bulk(dump):
        return ActionStream(
            exit_code=2,
            actions=[],
            stderr_bytes=0,
        )
    stdout, stderr, code = run_fe_evtx_ocsf_bulk(dump, evtx_path, threads=threads)
    if code != 0:
        return ActionStream(exit_code=code, actions=[], stderr_bytes=len(stderr.encode("utf-8")))
    try:
        actions = actions_from_ocsf_bulk_text(stdout)
    except (ValueError, json.JSONDecodeError) as exc:
        return ActionStream(
            exit_code=1,
            actions=[],
            stderr_bytes=len(stderr.encode("utf-8")) + len(str(exc)),
        )
    return ActionStream(
        exit_code=0,
        actions=actions,
        stderr_bytes=len(stderr.encode("utf-8")),
    )


def python_vs_python_parity(
    evtx_path: Path,
    *,
    threads: int = 1,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    dump_path: Optional[Path] = None,
    label: str = "",
) -> ParityResult:
    """Harness self-check: two independent Python oracle passes must match."""
    dump = dump_path or require_fe_evtx()
    left = collect_python_action_stream_from_evtx(
        evtx_path,
        threads=threads,
        dump_path=dump,
        case_name=case_name,
        system_name=system_name,
    )
    right = collect_python_action_stream_from_evtx(
        evtx_path,
        threads=threads,
        dump_path=dump,
        case_name=case_name,
        system_name=system_name,
    )
    return compare_action_streams(
        left,
        right,
        label=label or f"{evtx_path.name}@python_vs_python",
        threads=threads,
    )


def python_vs_python_jsonl_parity(
    jsonl: str,
    *,
    label: str = "jsonl",
) -> ParityResult:
    left = collect_python_action_stream_from_jsonl(jsonl)
    right = collect_python_action_stream_from_jsonl(jsonl)
    return compare_action_streams(left, right, label=f"{label}@python_vs_python", threads=1)


def run_fe_evtx_ocsf_bulk_jsonl(
    bin_path: Path,
    jsonl_path: Path,
    *,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    threads: int = 1,
    timeout_s: int = 3600,
) -> tuple[str, str, int]:
    cmd = [
        str(bin_path),
        "--no-confirm-overwrite",
        "--separate-json-attributes",
        "-o",
        "ocsf-bulk",
        "--from-jsonl",
        "--case",
        case_name,
        "--system",
        system_name,
        "--threads",
        str(threads),
        str(jsonl_path),
    ]
    try:
        os.chmod(bin_path, 0o755)
    except OSError:
        pass
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )
    return proc.stdout or "", proc.stderr or "", int(proc.returncode)


def collect_stream_action_stream_from_jsonl(
    jsonl: str,
    *,
    dump_path: Optional[Path] = None,
    threads: int = 1,
) -> ActionStream:
    dump = dump_path or require_fe_evtx()
    if not fe_evtx_supports_ocsf_bulk(dump):
        return ActionStream(exit_code=2, actions=[], stderr_bytes=0)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".jsonl", delete=False, encoding="utf-8"
    ) as tmp:
        tmp.write(jsonl)
        tmp_path = Path(tmp.name)
    try:
        stdout, stderr, code = run_fe_evtx_ocsf_bulk_jsonl(dump, tmp_path, threads=threads)
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass
    if code != 0:
        return ActionStream(exit_code=code, actions=[], stderr_bytes=len(stderr.encode("utf-8")))
    try:
        actions = actions_from_ocsf_bulk_text(stdout)
    except (ValueError, json.JSONDecodeError) as exc:
        return ActionStream(
            exit_code=1,
            actions=[],
            stderr_bytes=len(stderr.encode("utf-8")) + len(str(exc)),
        )
    return ActionStream(
        exit_code=0,
        actions=actions,
        stderr_bytes=len(stderr.encode("utf-8")),
    )


def python_vs_stream_jsonl_parity(
    jsonl: str,
    *,
    label: str = "jsonl",
    dump_path: Optional[Path] = None,
) -> ParityResult:
    dump = dump_path or require_fe_evtx()
    left = collect_python_action_stream_from_jsonl(jsonl)
    right = collect_stream_action_stream_from_jsonl(jsonl, dump_path=dump)
    return compare_action_streams(
        left,
        right,
        label=f"{label}@python_vs_stream",
        threads=1,
    )


def stream_threads_byte_identical(
    evtx_path: Path,
    *,
    dump_path: Optional[Path] = None,
    label: str = "",
) -> ParityResult:
    """ocsf-bulk stdout is byte-identical at threads 1 vs 4."""
    dump = dump_path or require_fe_evtx()
    out1, err1, code1 = run_fe_evtx_ocsf_bulk(dump, evtx_path, threads=1)
    out4, err4, code4 = run_fe_evtx_ocsf_bulk(dump, evtx_path, threads=4)
    left = ActionStream(exit_code=code1, actions=[], stderr_bytes=len(err1.encode("utf-8")))
    right = ActionStream(exit_code=code4, actions=[], stderr_bytes=len(err4.encode("utf-8")))
    result = ParityResult(
        label=label or f"{evtx_path.name}@stream_threads",
        threads=4,
        left=left,
        right=right,
    )
    if code1 != code4:
        result.mismatches.append(
            ParityMismatch(kind="exit_code", detail=f"stream threads exit {code1} vs {code4}")
        )
        return result
    if code1 != 0:
        return result
    if out1 != out4:
        result.mismatches.append(
            ParityMismatch(
                kind="stream_bytes",
                detail=(
                    f"ocsf-bulk stdout differs at threads 1 vs 4 (len {len(out1)} vs {len(out4)})"
                ),
            )
        )
    return result


def python_vs_stream_parity(
    evtx_path: Path,
    *,
    threads: int = 1,
    dump_path: Optional[Path] = None,
    label: str = "",
) -> ParityResult:
    """Compare Python oracle vs Rust ``ocsf-bulk`` on the same ``fe-evtx`` JSONL wire."""
    dump = dump_path or require_fe_evtx()
    stdout, stderr, code = run_fe_evtx_jsonl(dump, evtx_path, threads=threads)
    if code != 0:
        failed = ActionStream(exit_code=code, actions=[], stderr_bytes=len(stderr.encode("utf-8")))
        return compare_action_streams(
            failed,
            failed,
            label=label or f"{evtx_path.name}@python_vs_stream",
            threads=threads,
        )
    left = collect_python_action_stream_from_jsonl(stdout)
    left.stderr_bytes = len(stderr.encode("utf-8"))
    right = collect_stream_action_stream_from_jsonl(stdout, dump_path=dump, threads=threads)
    return compare_action_streams(
        left,
        right,
        label=label or f"{evtx_path.name}@python_vs_stream",
        threads=threads,
    )


def extract_public_security_evtx(dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = public_evtx_zip()
    if not zip_path.is_file():
        raise FileNotFoundError(f"public EVTX zip missing: {zip_path}")
    inner = "WS-PARSER/Windows/System32/winevt/Logs/Security.evtx"
    target = dest_dir / "public_security.evtx"
    with zipfile.ZipFile(zip_path) as zf:
        with zf.open(inner) as src, target.open("wb") as out:
            out.write(src.read())
    return target


def synthetic_tier1_jsonl_fixtures() -> dict[str, str]:
    """Named synthetic JSONL blobs from tier1 fixtures (no binary EVTX required)."""
    specs = {
        "tier1_4624_network": _tier1.raw_4624_network(),
        "tier1_4625": _tier1.raw_4625(),
        "tier1_7045": _tier1.raw_7045(),
        "tier1_powershell_4104": _tier1.raw_powershell_4104_userid(),
    }
    out: dict[str, str] = {}
    for name, raw in specs.items():
        out[name] = json.dumps(raw, ensure_ascii=False) + "\n"
    return out


def prepare_inputs(work_dir: Path) -> dict[str, Path | str]:
    """Public Security.evtx plus synthetic tier1 JSONL (in-memory keys end with .jsonl)."""
    work_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path | str] = {}
    paths["public_security"] = extract_public_security_evtx(work_dir / "public")
    for name, jsonl in synthetic_tier1_jsonl_fixtures().items():
        paths[f"synthetic/{name}"] = jsonl
    return paths


def iter_corpus_evtx(corpus_dir: Path) -> list[Path]:
    if not corpus_dir.is_dir():
        raise FileNotFoundError(f"corpus directory missing: {corpus_dir}")
    return sorted(p for p in corpus_dir.rglob("*.evtx") if p.is_file())


def run_suite(
    *,
    work_dir: Path,
    thread_counts: Sequence[int] = (1, 4),
    dump_path: Optional[Path] = None,
) -> list[ParityResult]:
    dump = dump_path or require_fe_evtx()
    inputs = prepare_inputs(work_dir)
    results: list[ParityResult] = []
    for label, item in sorted(inputs.items()):
        if isinstance(item, str):
            results.append(python_vs_python_jsonl_parity(item, label=label))
            results.append(python_vs_stream_jsonl_parity(item, label=label, dump_path=dump))
            continue
        for threads in thread_counts:
            results.append(
                python_vs_python_parity(
                    item,
                    threads=threads,
                    dump_path=dump,
                    label=f"{label}@threads={threads}",
                )
            )
            results.append(
                python_vs_stream_parity(
                    item,
                    threads=threads,
                    dump_path=dump,
                    label=f"{label}@python_vs_stream@{threads}",
                )
            )
        results.append(
            stream_threads_byte_identical(
                item,
                dump_path=dump,
                label=f"{label}@stream_threads_1_vs_4",
            )
        )
    return results


def run_corpus_dir(
    corpus_dir: Path,
    *,
    thread_counts: Sequence[int] = (1, 4),
    dump_path: Optional[Path] = None,
) -> list[ParityResult]:
    dump = dump_path or require_fe_evtx()
    results: list[ParityResult] = []
    for evtx_path in iter_corpus_evtx(corpus_dir):
        rel = evtx_path.relative_to(corpus_dir)
        label = str(rel).replace(os.sep, "/")
        for threads in thread_counts:
            results.append(
                python_vs_python_parity(
                    evtx_path,
                    threads=threads,
                    dump_path=dump,
                    label=f"{label}@threads={threads}",
                )
            )
            results.append(
                python_vs_stream_parity(
                    evtx_path,
                    threads=threads,
                    dump_path=dump,
                    label=f"{label}@python_vs_stream@{threads}",
                )
            )
    return results


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="evtx_action_parity",
        description=(
            "Compare EVTX bulk-action streams (Python oracle vs future ocsf-bulk). "
            "Public/synthetic samples only (contoso / WS-01)."
        ),
    )
    parser.add_argument(
        "evtx",
        nargs="?",
        default="",
        help="Optional single .evtx path (public/synthetic only)",
    )
    parser.add_argument(
        "--suite",
        action="store_true",
        help="Run public Security.evtx + tier1 JSONL fixtures (in-repo, no network)",
    )
    parser.add_argument(
        "--corpus-dir",
        default="",
        help="Local directory tree of .evtx files (e.g. fetched Plaso samples)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=1,
        help="Thread count for a single-file run (default 1)",
    )
    parser.add_argument(
        "--work-dir",
        default="",
        help="Working directory for --suite extraction",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Print JSON only",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        dump = require_fe_evtx()
    except FileNotFoundError as exc:
        if parity_required():
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(f"skip: {exc}", file=sys.stderr)
        return 0

    results: list[ParityResult]
    try:
        if args.corpus_dir:
            results = run_corpus_dir(
                Path(args.corpus_dir),
                dump_path=dump,
            )
        elif args.suite:
            work = (
                Path(args.work_dir)
                if args.work_dir
                else Path(tempfile.mkdtemp(prefix="evtx-action-parity-"))
            )
            results = run_suite(work_dir=work, dump_path=dump)
        else:
            if not args.evtx:
                parser.error("provide a .evtx path, --suite, or --corpus-dir")
            evtx_path = Path(args.evtx)
            if not evtx_path.is_file():
                print(f"error: EVTX file not found: {evtx_path}", file=sys.stderr)
                return 2
            results = [
                python_vs_python_parity(
                    evtx_path,
                    threads=args.threads,
                    dump_path=dump,
                    label=evtx_path.name,
                )
            ]
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = {
        "mode": "python_vs_stream",
        "case_name": CASE_NAME,
        "system_name": SYSTEM_NAME,
        "parity_ingest_time": PARITY_INGEST_ISO,
        "results": [result_to_dict(r) for r in results],
        "failed": sum(1 for r in results if not r.ok),
        "passed": sum(1 for r in results if r.ok),
    }
    blob = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if "WS-PARSER" in blob:
        print("error: content leak (WS-PARSER) in parity output", file=sys.stderr)
        return 1

    if args.json_only:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"EVTX action parity: passed={payload['passed']} failed={payload['failed']}")
        for r in results:
            status = "ok" if r.ok else "FAIL"
            print(f"  [{status}] {r.label} actions={len(r.left.actions)} exit={r.left.exit_code}")
            for m in r.mismatches[:5]:
                idx = f"@{m.index}" if m.index is not None else ""
                print(f"    - {m.kind}{idx}: {m.detail}")
        print(json.dumps(payload, indent=2, sort_keys=True))

    return 0 if payload["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
