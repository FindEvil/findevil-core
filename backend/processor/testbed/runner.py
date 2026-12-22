"""Parse one corpus file offline and return a content-free result dict."""

from __future__ import annotations

import os
import resource
import shutil
import statistics
import tempfile
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

AttemptCb = Optional[Callable[..., None]]

from processor.parse_file_status import (
    ERROR_UNSUPPORTED,
    STATUS_FAILED,
    STATUS_PARTIAL,
    STATUS_UNSUPPORTED,
    classify_exception,
    resolve_success_status,
)
from processor.parser_registry import known_parser_names, resolve_parser
from processor.parsers.evtx.stage_detail import (
    EvtxStageRecorder,
    evtx_stage_detail_enabled,
    install_evtx_stage_recorder,
    reset_evtx_stage_recorder,
)
from processor.parsers.stage_timing import StageRecorder, install_recorder, reset_recorder
from processor.testbed import DEFAULT_SINK, SINK_DRY, SINK_ES_LOCAL
from processor.testbed.cores import parser_parallel_mode
from processor.testbed.dry_es import (
    DryElasticsearch,
    DryEsUnimplementedError,
    dry_parse_environment,
)
from processor.testbed.evtx_stages import build_file_evtx_stages
from processor.testbed.hash_id import file_id_for_path
from processor.testbed.inventory import CorpusItem, primary_parser
from processor.testbed.memory import PeakRssSampler
from processor.testbed.mft_backends import (
    is_mft_routed_parser,
    mft_backend_environment,
    registry_parser_name,
)
from processor.testbed.sanitize import (
    extract_failure_byte_offset,
    sanitize_failure_text,
    stderr_tail_sanitized,
    structural_notes_from_exception,
)
from processor.testbed.stages import build_file_stages, stage_model_for
from processor.testbed.types import implied_detected_type


def stage_timing_enabled() -> bool:
    """``TESTBED_STAGE_TIMING=0`` disables recorder install (overhead A/B)."""
    raw = (os.environ.get("TESTBED_STAGE_TIMING") or "1").strip().lower()
    return raw not in ("0", "false", "no", "off")


def _median_low_index(values: list[float]) -> int:
    """Index of the median-low value (lower middle when even count)."""
    if not values:
        return 0
    ordered = sorted(range(len(values)), key=lambda i: values[i])
    n = len(ordered)
    if n % 2 == 1:
        return ordered[n // 2]
    return ordered[n // 2 - 1]


def _children_cpu_ms() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (float(usage.ru_utime) + float(usage.ru_stime)) * 1000.0


def _self_cpu_ms() -> float:
    """Parent Python user+sys. Used only when EVTX stage detail is installed."""
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return (float(usage.ru_utime) + float(usage.ru_stime)) * 1000.0


def resolve_sink(sink: str | None = None) -> str:
    raw = (sink or os.environ.get("TESTBED_SINK") or DEFAULT_SINK).strip().lower()
    if raw in (SINK_DRY, "fake", "count"):
        return SINK_DRY
    if raw in (SINK_ES_LOCAL, "es", "elasticsearch"):
        return SINK_ES_LOCAL
    raise ValueError(f"unknown testbed sink: {sink!r} (expected dry or es-local)")


@contextmanager
def _thread_env(cores: int) -> Iterator[None]:
    """Cap Rust/parser worker threads for this measurement."""
    previous = {
        "FE_PARSER_THREADS": os.environ.get("FE_PARSER_THREADS"),
        "RAYON_NUM_THREADS": os.environ.get("RAYON_NUM_THREADS"),
    }
    os.environ["FE_PARSER_THREADS"] = str(cores)
    os.environ["RAYON_NUM_THREADS"] = str(cores)
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def run_one(
    item: CorpusItem,
    *,
    salt: bytes,
    work_root: Path,
    cores: int = 1,
    timing_repeats: int = 1,
    warmup: bool = False,
    parser_name: Optional[str] = None,
    on_attempt: AttemptCb = None,
) -> dict[str, Any]:
    """Execute routing + parse for one file; never put paths in the result.

    When ``timing_repeats`` > 1 (or warmup), runs an unmeasured warm-up then
    ``timing_repeats`` timed parses and records the **median** wall time.

    ``parser_name`` overrides the routed primary parser (used for dual-MFT).
    ``on_attempt`` is called after each warm-up / timed parse with content-free
    kwargs (kind, attempt, attempts, row).
    """
    file_id = file_id_for_path(item.path, salt)
    if parser_name is None:
        parser_name = primary_parser(item.decision)
    detected = item.decision.detected_type
    method = item.decision.method
    inferred_notes: list[str] = []
    parallel_mode = parser_parallel_mode(parser_name)

    if detected is None and parser_name:
        inferred = implied_detected_type(parser_name)
        if inferred:
            detected = inferred
            if method == "extension":
                inferred_notes.append("type inferred from extension")
            elif method == "name":
                inferred_notes.append("type inferred from name")

    base: dict[str, Any] = {
        "file_id": file_id,
        "size_bytes": item.size_bytes,
        "detected_type": _safe_token(detected),
        "parser": _safe_token(parser_name),
        "routing_method": method
        if method in ("signature", "name", "extension", "none")
        else "none",
        "status": STATUS_UNSUPPORTED,
        "wall_time_ms": 0.0,
        "peak_rss_bytes": 0,
        "records_out": 0,
        "failed_records": 0,
        "error_class": "",
        "failure_byte_offset": None,
        "structural_notes": list(inferred_notes),
        "cores": int(cores),
        "parallel_mode": parallel_mode,
        "timing_repeats": int(max(1, timing_repeats)),
        "process_exit_code": None,
        "failure_detail": "",
        "sanitized_stderr_tail": "",
        "fe_skipped_empty": 0,
        "fe_bad_signature": 0,
        "fe_fixup_mismatches": 0,
        "legacy_stderr_error_count": 0,
        "stages": None,
        "evtx_stages": None,
    }

    if parser_name is None:
        base["status"] = STATUS_UNSUPPORTED
        base["error_class"] = ERROR_UNSUPPORTED
        note = "no parser for detected type" if detected else "no parser routed"
        base["structural_notes"] = [*inferred_notes, note]
        return base

    registry_name = (
        registry_parser_name(parser_name) if is_mft_routed_parser(parser_name) else parser_name
    )
    if registry_name not in known_parser_names():
        base["status"] = STATUS_UNSUPPORTED
        base["error_class"] = ERROR_UNSUPPORTED
        base["structural_notes"] = [*inferred_notes, "unknown parser name"]
        return base

    media_system = work_root / "media" / "contoso" / "WS-01"
    media_system.mkdir(parents=True, exist_ok=True)
    dest = media_system / f"artifact-{file_id[:16]}{_suffix(item.path)}"
    try:
        shutil.copyfile(item.path, dest)
    except OSError as exc:
        base["status"] = STATUS_FAILED
        base["error_class"] = classify_exception(exc)
        base["structural_notes"] = [
            *inferred_notes,
            *structural_notes_from_exception(exc),
        ]
        base["failure_detail"] = sanitize_failure_text(f"{type(exc).__name__}: io error")
        return base

    repeats = max(1, int(timing_repeats))
    timed_ms: list[float] = []
    timed_rows: list[dict[str, Any]] = []
    peak_rss = 0
    last_row: dict[str, Any] | None = None

    with _thread_env(cores):
        if warmup:
            # Discarded warm-up — primes page cache / process startup.
            # No stage recorder (grill Q5 / Scope 4: install only on timed repeats).
            last_row = _parse_once(
                parser_name=parser_name,
                dest=dest,
                media_system=media_system,
                inferred_notes=inferred_notes,
                record_stages=False,
            )
            peak_rss = max(peak_rss, int(last_row.get("peak_rss_bytes") or 0))
            if on_attempt is not None:
                on_attempt(
                    kind="warmup",
                    attempt=0,
                    attempts=repeats,
                    row=last_row,
                    file_id=file_id,
                )

        for attempt_i in range(1, repeats + 1):
            last_row = _parse_once(
                parser_name=parser_name,
                dest=dest,
                media_system=media_system,
                inferred_notes=inferred_notes,
                record_stages=True,
            )
            timed_ms.append(float(last_row.get("wall_time_ms") or 0.0))
            timed_rows.append(last_row)
            peak_rss = max(peak_rss, int(last_row.get("peak_rss_bytes") or 0))
            if on_attempt is not None:
                on_attempt(
                    kind="repeat",
                    attempt=attempt_i,
                    attempts=repeats,
                    row=last_row,
                    file_id=file_id,
                )

    assert last_row is not None
    assert timed_rows
    median_ms = float(statistics.median(timed_ms)) if timed_ms else 0.0
    # Stages come from the median-low repeat (grill Q8); wall_time_ms stays median.
    chosen = timed_rows[_median_low_index(timed_ms)]
    base.update(chosen)
    base["wall_time_ms"] = round(median_ms, 3)
    base["peak_rss_bytes"] = peak_rss
    base["cores"] = int(cores)
    base["parallel_mode"] = parallel_mode
    base["timing_repeats"] = repeats
    base["stages"] = chosen.get("stages")
    base["evtx_stages"] = chosen.get("evtx_stages")
    # Keep inferred type notes even if chosen overwrote structural_notes
    notes = list(chosen.get("structural_notes") or [])
    for note in inferred_notes:
        if note not in notes:
            notes.insert(0, note)
    base["structural_notes"] = notes
    return base


def _parse_once(
    *,
    parser_name: str,
    dest: Path,
    media_system: Path,
    inferred_notes: list[str],
    record_stages: bool = True,
) -> dict[str, Any]:
    """One parse attempt; returns outcome fields (no file_id / routing).

    ``record_stages=False`` skips installing the stage recorder (warm-up path).
    """
    out: dict[str, Any] = {
        "status": STATUS_FAILED,
        "wall_time_ms": 0.0,
        "peak_rss_bytes": 0,
        "records_out": 0,
        "failed_records": 0,
        "error_class": "",
        "failure_byte_offset": None,
        "structural_notes": list(inferred_notes),
        "process_exit_code": None,
        "failure_detail": "",
        "sanitized_stderr_tail": "",
        "fe_skipped_empty": 0,
        "fe_bad_signature": 0,
        "fe_fixup_mismatches": 0,
        "legacy_stderr_error_count": 0,
        "stages": None,
        "evtx_stages": None,
    }
    sampler = PeakRssSampler()
    sampler.start()
    started = time.perf_counter()
    backend_ctx = (
        mft_backend_environment(parser_name) if is_mft_routed_parser(parser_name) else nullcontext()
    )
    sink = resolve_sink()
    invoke_name = (
        registry_parser_name(parser_name) if is_mft_routed_parser(parser_name) else parser_name
    )
    model = stage_model_for(invoke_name)
    do_record = bool(record_stages) and stage_timing_enabled() and model is not None
    do_evtx = bool(record_stages) and evtx_stage_detail_enabled() and invoke_name == "evtx"
    recorder: StageRecorder | None = None
    recorder_token = None
    evtx_recorder: EvtxStageRecorder | None = None
    evtx_token = None
    child_cpu_before = _children_cpu_ms() if do_record else 0.0
    py_cpu_before = 0.0
    result = None

    def evtx_detail(wall_ms: float) -> dict[str, Any] | None:
        if not do_evtx or evtx_recorder is None:
            return None
        python_cpu_ms = max(0.0, _self_cpu_ms() - py_cpu_before)
        return build_file_evtx_stages(
            wall_ms=wall_ms,
            dump_ms=None if recorder is None else recorder.dump_ms,
            loads_ms=evtx_recorder.ms("loads"),
            map_ms=evtx_recorder.ms("map"),
            blob_ms=evtx_recorder.ms("blob"),
            bulk_ms=None if recorder is None else recorder.bulk_ms,
            python_cpu_ms=python_cpu_ms,
        )

    try:
        with backend_ctx:
            if sink == SINK_DRY:
                parse_ctx = dry_parse_environment()
            else:
                parse_ctx = nullcontext()
            with parse_ctx:
                module_path, class_name = resolve_parser(invoke_name)
                module = __import__(module_path, fromlist=[class_name])
                parser_class = getattr(module, class_name)
                parser = parser_class()
                if sink == SINK_DRY:
                    # Shared counting sink from the environment when available;
                    # always pin a complete DryElasticsearch on the instance.
                    parser.es = DryElasticsearch()
                if do_record:
                    recorder = StageRecorder()
                    recorder_token = install_recorder(recorder)
                if do_evtx:
                    evtx_recorder = EvtxStageRecorder()
                    evtx_token = install_evtx_stage_recorder(evtx_recorder)
                    py_cpu_before = _self_cpu_ms()
                try:
                    result = _invoke_parse(parser, invoke_name, dest, media_system)
                finally:
                    if recorder_token is not None:
                        reset_recorder(recorder_token)
                        recorder_token = None
                    if evtx_token is not None:
                        reset_evtx_stage_recorder(evtx_token)
                        evtx_token = None
    except DryEsUnimplementedError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        peak = sampler.stop()
        detail = sanitize_failure_text(f"DryEsUnimplementedError: {exc}")
        notes = [
            *inferred_notes,
            "exception=DryEsUnimplementedError",
            "dry es shim",
        ]
        out.update(
            {
                "status": STATUS_FAILED,
                "wall_time_ms": round(elapsed_ms, 3),
                "peak_rss_bytes": peak,
                "error_class": "transient",
                "structural_notes": [n for n in notes if n],
                "failure_detail": detail,
                "stages": _stages_from_recorder(
                    model=model,
                    wall_ms=elapsed_ms,
                    recorder=recorder,
                    child_cpu_before=child_cpu_before,
                    enabled=do_record,
                ),
                "evtx_stages": evtx_detail(elapsed_ms),
            }
        )
        return out
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        peak = sampler.stop()
        detail = sanitize_failure_text(f"{type(exc).__name__}: {exc}")
        out.update(
            {
                "status": STATUS_FAILED,
                "wall_time_ms": round(elapsed_ms, 3),
                "peak_rss_bytes": peak,
                "error_class": classify_exception(exc),
                "failure_byte_offset": extract_failure_byte_offset(f"{exc}"),
                "structural_notes": [
                    *inferred_notes,
                    *structural_notes_from_exception(exc),
                ],
                "failure_detail": detail,
                "stages": _stages_from_recorder(
                    model=model,
                    wall_ms=elapsed_ms,
                    recorder=recorder,
                    child_cpu_before=child_cpu_before,
                    enabled=do_record,
                ),
                "evtx_stages": evtx_detail(elapsed_ms),
            }
        )
        return out
    finally:
        if recorder_token is not None:
            reset_recorder(recorder_token)
        if evtx_token is not None:
            reset_evtx_stage_recorder(evtx_token)

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    peak = sampler.stop()
    stages = _stages_from_recorder(
        model=model,
        wall_ms=elapsed_ms,
        recorder=recorder,
        child_cpu_before=child_cpu_before,
        enabled=do_record,
    )
    evtx_stages = evtx_detail(elapsed_ms)
    records = 0
    failed = 0
    success = False
    exit_code = None
    stderr_raw = ""
    err_text = ""
    fe_skipped_empty = 0
    fe_bad_signature = 0
    fe_fixup_mismatches = 0
    legacy_stderr_error_count = 0
    if result is not None:
        success = bool(getattr(result, "success", False))
        data = getattr(result, "parsed_data", None)
        if isinstance(data, dict):
            records = int(data.get("total_records") or 0)
            failed = int(data.get("failed_records") or 0)
            if data.get("process_exit_code") is not None:
                try:
                    exit_code = int(data["process_exit_code"])
                except (TypeError, ValueError):
                    exit_code = None
            stderr_raw = str(data.get("stderr_tail") or "")
            if data.get("error") and not err_text:
                err_text = str(data.get("error"))
            fe_skipped_empty = int(data.get("fe_skipped_empty") or 0)
            fe_bad_signature = int(data.get("fe_bad_signature") or 0)
            fe_fixup_mismatches = int(data.get("fe_fixup_mismatches") or 0)
            legacy_stderr_error_count = int(data.get("legacy_stderr_error_count") or 0)
        err = getattr(result, "error", None)
        if err:
            err_text = str(err)

    notes = list(inferred_notes)
    detail = ""
    stderr_sanitized = stderr_tail_sanitized(stderr_raw) if stderr_raw else ""
    skip_fields = {
        "fe_skipped_empty": fe_skipped_empty,
        "fe_bad_signature": fe_bad_signature,
        "fe_fixup_mismatches": fe_fixup_mismatches,
        "legacy_stderr_error_count": legacy_stderr_error_count,
    }

    if err_text and not success:
        synth = Exception(err_text)
        notes = [*inferred_notes, *structural_notes_from_exception(synth)]
        if exit_code is not None:
            exit_note = f"exit_code {exit_code}"
            if exit_note not in notes:
                notes.append(exit_note)
        detail = sanitize_failure_text(err_text)
        out.update(
            {
                "status": STATUS_FAILED,
                "wall_time_ms": round(elapsed_ms, 3),
                "peak_rss_bytes": peak,
                "records_out": records,
                "failed_records": failed,
                "error_class": classify_exception(Exception(err_text)),
                "failure_byte_offset": extract_failure_byte_offset(err_text),
                "structural_notes": notes,
                "process_exit_code": exit_code,
                "failure_detail": detail,
                "sanitized_stderr_tail": stderr_sanitized,
                "stages": stages,
                "evtx_stages": evtx_stages,
                **skip_fields,
            }
        )
        return out

    if success:
        status = resolve_success_status(records_processed=records, failed_records=failed)
        error_class = "parse" if status == STATUS_PARTIAL else ""
    else:
        status = STATUS_FAILED
        error_class = "parse"
        detail = sanitize_failure_text(err_text or "parse failed with no detail")

    out.update(
        {
            "status": status,
            "wall_time_ms": round(elapsed_ms, 3),
            "peak_rss_bytes": peak,
            "records_out": records,
            "failed_records": failed,
            "error_class": error_class,
            "structural_notes": notes,
            "process_exit_code": exit_code,
            "failure_detail": detail,
            "sanitized_stderr_tail": stderr_sanitized,
            "stages": stages,
            "evtx_stages": evtx_stages,
            **skip_fields,
        }
    )
    return out


def _stages_from_recorder(
    *,
    model: Optional[str],
    wall_ms: float,
    recorder: StageRecorder | None,
    child_cpu_before: float,
    enabled: bool,
) -> Optional[dict[str, Any]]:
    if not enabled or model is None or recorder is None:
        return None
    child_delta = max(0.0, _children_cpu_ms() - child_cpu_before)
    return build_file_stages(
        model=model,
        wall_ms=wall_ms,
        dump_ms=recorder.dump_ms,
        map_ms=recorder.map_ms,
        bulk_ms=recorder.bulk_ms,
        child_cpu_ms=child_delta,
    )


def _invoke_parse(parser: Any, parser_name: str, input_file: Path, system_folder: Path):
    # Logical label ``mft-csv`` is remapped to ``mft`` before this call.
    if parser_name in ("mft", "mft2es", "evtx"):
        return parser.parse(input_file, system_folder, progress=None)
    if parser_name == "registry":
        return parser.parse(input_file, system_folder, hive_source="primary")
    return parser.parse(input_file, system_folder)


def _suffix(path: Path) -> str:
    suffix = path.suffix
    if not suffix or len(suffix) > 32:
        return ""
    cleaned = "".join(c for c in suffix if c.isalnum() or c == ".")
    return cleaned if cleaned.startswith(".") else ""


def _safe_token(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    # Allow hyphens so logical labels like ``mft-csv`` survive into results.
    cleaned = "".join(c if c.isalnum() or c in "_-" else "_" for c in text)
    return cleaned or None


def make_work_root() -> Path:
    return Path(tempfile.mkdtemp(prefix="fe-testbed-"))
