"""Run today's ShellBags CLI and diff against committed golden JSONL (#404 / #407).

Public samples only. When hives cannot be fetched (offline / network error),
callers should skip with a clear message rather than fail the suite.
Hash mismatches and CLI / golden diffs always fail.

The committed goldens are a one-time #404 baseline capture. Regenerating them
uses today's YARP-backed CLI; do not reinstall any retired hive package for that.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .fetch_samples import (
    DEFAULT_CACHE,
    DEFAULT_MANIFEST,
    cache_path_for_sample,
    fetch_sample,
    load_manifest,
)

SHELLBAGS_CLI = Path(__file__).resolve().parent.parent / "shellbags.py"
PUBLIC_SAMPLES_ROOT = Path(__file__).resolve().parent


def _backend_root() -> Path | None:
    """Directory that contains ``processor/`` (``/app`` in the backend image)."""
    for parent in SHELLBAGS_CLI.resolve().parents:
        if (parent / "processor" / "parsers").is_dir():
            return parent
    return None


def _shellbags_cli_env() -> dict[str, str]:
    """Env for shellbags.py subprocesses (PYTHONPATH like shellbags2es)."""
    env = os.environ.copy()
    root = _backend_root()
    if root is not None:
        existing = env.get("PYTHONPATH", "").strip()
        root_s = str(root)
        env["PYTHONPATH"] = root_s if not existing else f"{root_s}{os.pathsep}{existing}"
    return env


class SampleFetchError(Exception):
    """Raised when a public sample cannot be downloaded (offline / transport)."""


def default_cache_dir() -> Path:
    env = os.environ.get("SHELLBAGS_PUBLIC_CACHE_DIR", "").strip()
    if env:
        return Path(env)
    return DEFAULT_CACHE


def list_samples(manifest_path: Path = DEFAULT_MANIFEST) -> list[dict[str, Any]]:
    doc = load_manifest(manifest_path)
    return list(doc.get("samples") or [])


def ensure_sample(
    sample: dict[str, Any],
    cache_dir: Path | None = None,
) -> Path:
    """Return a local path to the sample hive, downloading if needed.

    Raises SampleFetchError only on transport / offline failures so tests can
    skip. SHA-256 mismatch and other integrity errors propagate as ValueError.
    """
    cache = cache_dir or default_cache_dir()
    seed = os.environ.get("SHELLBAGS_PUBLIC_SAMPLE_SEED", "").strip()
    if seed:
        seed_dir = Path(seed)
        seed_path = cache_path_for_sample(sample["id"], seed_dir)
        if seed_path.is_file():
            cache.mkdir(parents=True, exist_ok=True)
            dest = cache_path_for_sample(sample["id"], cache)
            if not dest.is_file():
                dest.write_bytes(seed_path.read_bytes())
            try:
                return fetch_sample(sample, cache, force=False, quiet=True)
            except RuntimeError as exc:
                raise SampleFetchError(str(exc)) from exc

    try:
        return fetch_sample(sample, cache, force=False, quiet=True)
    except RuntimeError as exc:
        raise SampleFetchError(str(exc)) from exc


def run_shellbags_jsonl(
    hive_path: Path,
    *,
    stable_basename: str,
) -> list[dict[str, Any]]:
    """Run shellbags.py -o jsonl on a copy with a stable basename.

    Copying under a temp dir without a ``Users`` path component keeps
    ``actor.user.name`` attribution stable across cache locations.
    """
    if not SHELLBAGS_CLI.is_file():
        raise FileNotFoundError(f"ShellBags CLI not found: {SHELLBAGS_CLI}")

    with tempfile.TemporaryDirectory(prefix="shellbags-golden-") as tmp:
        work = Path(tmp)
        dest = work / stable_basename
        shutil.copy2(hive_path, dest)
        proc = subprocess.run(
            [sys.executable, str(SHELLBAGS_CLI), str(dest), "-o", "jsonl"],
            capture_output=True,
            text=True,
            check=False,
            env=_shellbags_cli_env(),
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"shellbags.py failed rc={proc.returncode} for {hive_path.name}\n"
                f"stderr:\n{proc.stderr}"
            )
        records: list[dict[str, Any]] = []
        for line_no, line in enumerate(proc.stdout.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"invalid JSONL from shellbags.py at line {line_no}: {exc}"
                ) from exc
        return records


def load_golden_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"invalid golden JSONL {path} line {line_no}: {exc}") from exc
    return records


def write_golden_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(rec, ensure_ascii=False, separators=(", ", ": ")) for rec in records]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


# Fields added in #406; ignored when comparing against #404/#405 goldens.
_RECOVERY_FIELD_NAMES = frozenset({"is_deleted", "recovered_from_logs"})


def strip_recovery_fields(record: dict[str, Any]) -> dict[str, Any]:
    """Drop top-level and unmapped recovery flags for existing-field golden diffs."""
    cleaned = {k: v for k, v in record.items() if k not in _RECOVERY_FIELD_NAMES}
    unmapped = cleaned.get("unmapped")
    if isinstance(unmapped, dict):
        cleaned = {
            **cleaned,
            "unmapped": {k: v for k, v in unmapped.items() if k not in _RECOVERY_FIELD_NAMES},
        }
    return cleaned


def active_shellbag_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep non-deleted BagMRU rows (golden baseline is active entries only)."""
    active: list[dict[str, Any]] = []
    for record in records:
        if record.get("is_deleted"):
            continue
        unmapped = record.get("unmapped")
        if isinstance(unmapped, dict) and unmapped.get("is_deleted"):
            continue
        active.append(record)
    return active


def _canonical(records: list[dict[str, Any]]) -> list[str]:
    """Stable line form for equality (sorted keys within each object)."""
    return [json.dumps(rec, sort_keys=True, ensure_ascii=False) for rec in records]


def diff_records(
    actual: list[dict[str, Any]],
    expected: list[dict[str, Any]],
) -> list[str]:
    """Return human-readable mismatch lines; empty list means ordered equal."""
    actual_lines = _canonical(actual)
    expected_lines = _canonical(expected)
    if actual_lines == expected_lines:
        return []

    problems: list[str] = []
    if len(actual_lines) != len(expected_lines):
        problems.append(
            f"record count differs: actual={len(actual_lines)} expected={len(expected_lines)}"
        )

    if actual_lines != expected_lines and sorted(actual_lines) == sorted(expected_lines):
        problems.append("record order differs (same multiset); golden comparison is ordered")

    limit = min(len(actual_lines), len(expected_lines))
    reported = 0
    for index in range(limit):
        if actual_lines[index] != expected_lines[index]:
            problems.append(
                f"order/content mismatch at index {index}: "
                f"actual={actual_lines[index][:160]!r} "
                f"expected={expected_lines[index][:160]!r}"
            )
            reported += 1
            if reported >= 20:
                problems.append("... truncated remaining index mismatches")
                break

    exp_set = set(expected_lines)
    act_set = set(actual_lines)
    missing = sorted(exp_set - act_set)
    extra = sorted(act_set - exp_set)
    for line in missing[:20]:
        problems.append(f"missing in actual: {line[:200]}")
    for line in extra[:20]:
        problems.append(f"extra in actual: {line[:200]}")
    if len(missing) > 20 or len(extra) > 20:
        problems.append(f"... truncated ({len(missing)} missing, {len(extra)} extra total)")
    return problems


def golden_path_for_sample(sample: dict[str, Any], root: Path = PUBLIC_SAMPLES_ROOT) -> Path:
    rel = sample["golden"]
    return root / rel


def records_for_golden_compare(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize CLI output for golden compare/regenerate (active rows, no recovery flags).

    Must stay symmetric between :func:`compare_sample_to_golden` and
    :func:`regenerate_goldens` so a regenerate-then-compare round-trip passes.
    """
    return [strip_recovery_fields(r) for r in active_shellbag_records(records)]


def compare_sample_to_golden(
    sample: dict[str, Any],
    *,
    cache_dir: Path | None = None,
    samples_root: Path = PUBLIC_SAMPLES_ROOT,
) -> list[str]:
    """Fetch sample, run CLI, diff against golden. Returns problem strings.

    Compares existing fields only: strips ``is_deleted`` / ``recovered_from_logs``
    and ignores deleted/remnant rows so #404 goldens stay valid (#406).
    """
    hive = ensure_sample(sample, cache_dir=cache_dir)
    actual = run_shellbags_jsonl(hive, stable_basename=sample["stable_basename"])
    golden = golden_path_for_sample(sample, samples_root)
    if not golden.is_file():
        return [f"golden file missing: {golden}"]
    expected = load_golden_jsonl(golden)
    return diff_records(
        records_for_golden_compare(actual),
        records_for_golden_compare(expected),
    )


def regenerate_goldens(
    *,
    cache_dir: Path | None = None,
    samples_root: Path = PUBLIC_SAMPLES_ROOT,
    manifest_path: Path = DEFAULT_MANIFEST,
) -> None:
    """Write golden JSONL for every manifest sample from today's CLI.

    Writes the same active-only, recovery-flag-stripped shape that
    :func:`compare_sample_to_golden` expects (not the full deleted stream).
    """
    for sample in list_samples(manifest_path):
        hive = ensure_sample(sample, cache_dir=cache_dir)
        records = run_shellbags_jsonl(hive, stable_basename=sample["stable_basename"])
        golden_records = records_for_golden_compare(records)
        out = golden_path_for_sample(sample, samples_root)
        write_golden_jsonl(out, golden_records)
        print(f"wrote {out} ({len(golden_records)} records)")
