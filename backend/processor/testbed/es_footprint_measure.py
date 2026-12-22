"""Measure Elasticsearch primary store for evtx-v2 and mft mapping variants (#670)."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

from elasticsearch import helpers

from processor.elasticsearch_client import elasticsearch_client_from_settings
from processor.parsers.es_footprint import FOOTPRINT_VARIANTS, prepare_index_body_for_variant
from processor.parsers.es_footprint_samples import (
    DEFAULT_CACHE_DIR,
    resolve_evtx_sample_path,
    resolve_mft_sample_path,
)
from processor.parsers.evtx.evtx import EVTXParser
from processor.parsers.mft.mft2es import MFTParser
from processor.parsers.search_blob import attach_search_blob

CASE_NAME = "footprint_measure"
SYSTEM_NAME = "ws-01"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _primary_store_bytes(es, index: str) -> tuple[int, int]:
    es.indices.refresh(index=index, ignore_unavailable=True)
    try:
        es.indices.forcemerge(index=index, max_num_segments=1, wait_for_completion=True)
    except Exception as exc:
        print(f"warn: forcemerge for {index}: {exc}", file=sys.stderr)
    stats = es.indices.stats(index=index, metric=["store", "docs"])
    block = stats.get("indices", {}).get(index, {}).get("primaries", {})
    store = int(block.get("store", {}).get("size_in_bytes") or 0)
    docs = int(block.get("docs", {}).get("count") or 0)
    return store, docs


def _run_fe_evtx_jsonl(evtx_path: Path) -> str:
    root = _repo_root()
    candidates = [
        root / "target" / "release" / "fe-evtx",
        root / "experiments" / "rust-parsers" / "target" / "release" / "fe-evtx",
    ]
    bin_path = next((p for p in candidates if p.is_file()), None)
    if bin_path is None:
        raise RuntimeError("fe-evtx binary not found; build rust parsers or use --json-only tests")
    proc = subprocess.run(
        [str(bin_path), str(evtx_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"fe-evtx failed: {proc.stderr or proc.stdout}")
    return proc.stdout


def _evtx_actions(jsonl: str, *, index: str) -> list[dict[str, Any]]:
    parser = EVTXParser()
    actions: list[dict[str, Any]] = []
    for action in parser._iter_actions_from_jsonl(  # noqa: SLF001
        jsonl,
        CASE_NAME,
        SYSTEM_NAME,
        [],
    ):
        if not action:
            continue
        action = dict(action)
        action["_index"] = index
        src = action.get("_source")
        if isinstance(src, dict):
            attach_search_blob(src)
        actions.append(action)
    return actions


def _fe_mft_ocsf_bulk(mft_path: Path) -> str:
    root = _repo_root()
    candidates = [
        root / "target" / "release" / "fe-mft",
        root / "experiments" / "rust-parsers" / "target" / "release" / "fe-mft",
    ]
    bin_path = next((p for p in candidates if p.is_file()), None)
    if bin_path is None:
        raise RuntimeError("fe-mft binary not found")
    proc = subprocess.run(
        [
            str(bin_path),
            "-o",
            "ocsf-bulk",
            "--case",
            CASE_NAME,
            "--system",
            SYSTEM_NAME,
            str(mft_path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"fe-mft failed: {proc.stderr or proc.stdout}")
    return proc.stdout


def _mft_actions(stream_text: str, *, index: str) -> list[dict[str, Any]]:
    parser = MFTParser()
    actions: list[dict[str, Any]] = []
    for action in parser._iter_actions_from_ocsf_bulk(io.StringIO(stream_text)):  # noqa: SLF001
        if not action:
            continue
        action = dict(action)
        action["_index"] = index
        actions.append(action)
    return actions


def _index_actions(
    es, index: str, mapping_body: dict[str, Any], actions: list[dict[str, Any]]
) -> None:
    if es.indices.exists(index=index):
        es.indices.delete(index=index, ignore=[404])
    es.indices.create(index=index, body=mapping_body)
    if not actions:
        return
    helpers.streaming_bulk(es, actions, chunk_size=500, refresh="wait_for")


def measure_artifact(
    es,
    *,
    artifact: str,
    raw_bytes: int,
    actions: list[dict[str, Any]],
    base_mapping: dict[str, Any],
    index_prefix: str,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for variant in FOOTPRINT_VARIANTS:
        index = f"{index_prefix}-{artifact}-{variant}-{uuid.uuid4().hex[:8]}"
        body = prepare_index_body_for_variant(artifact, base_mapping, variant)
        try:
            _index_actions(es, index, body, actions)
            primary_bytes, doc_count = _primary_store_bytes(es, index)
        finally:
            es.indices.delete(index=index, ignore=[404])
        ratio = (primary_bytes / raw_bytes) if raw_bytes else 0.0
        rows.append(
            {
                "artifact": artifact,
                "variant": variant,
                "raw_input_bytes": raw_bytes,
                "es_primary_bytes": primary_bytes,
                "doc_count": doc_count,
                "raw_to_index_ratio": round(ratio, 4),
            }
        )
    return rows


def run_measure(*, cache_dir: Path, es_hosts: str | None) -> list[dict[str, Any]]:
    if es_hosts:
        os.environ["ELASTICSEARCH_HOSTS"] = es_hosts
    es = elasticsearch_client_from_settings()
    if not es.ping():
        raise RuntimeError("Elasticsearch is not reachable (start local Docker ES from T4 docs)")

    evtx_path = resolve_evtx_sample_path(cache_dir)
    mft_path = resolve_mft_sample_path(cache_dir)
    evtx_raw = evtx_path.read_bytes()
    mft_raw = mft_path.read_bytes()

    evtx_jsonl = _run_fe_evtx_jsonl(evtx_path)
    mft_bulk = _fe_mft_ocsf_bulk(mft_path)

    evtx_parser = EVTXParser()
    mft_parser = MFTParser()
    prefix = "footprint-measure"

    evtx_rows = measure_artifact(
        es,
        artifact="evtx-v2",
        raw_bytes=len(evtx_raw),
        actions=_evtx_actions(evtx_jsonl, index="placeholder"),
        base_mapping=evtx_parser.get_index_mapping(),
        index_prefix=prefix,
    )
    mft_rows = measure_artifact(
        es,
        artifact="mft",
        raw_bytes=len(mft_raw),
        actions=_mft_actions(mft_bulk, index="placeholder"),
        base_mapping=mft_parser.get_index_mapping(),
        index_prefix=prefix,
    )
    return evtx_rows + mft_rows


def format_markdown_table(rows: list[dict[str, Any]]) -> str:
    header = "| Artifact | Variant | Raw input (MiB) | ES primary (MiB) | Docs | Raw→index |"
    sep = "| --- | --- | ---: | ---: | ---: | ---: |"
    lines = [header, sep]
    for row in rows:
        raw_mib = row["raw_input_bytes"] / (1024 * 1024)
        pri_mib = row["es_primary_bytes"] / (1024 * 1024)
        lines.append(
            f"| {row['artifact']} | {row['variant']} | {raw_mib:.2f} | {pri_mib:.2f} | "
            f"{row['doc_count']} | {row['raw_to_index_ratio']:.2f} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure ES index footprint variants (#670)")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--es-hosts", default="", help="Override ELASTICSEARCH_HOSTS")
    parser.add_argument("--json-out", type=Path, help="Write JSON rows to this path")
    args = parser.parse_args(argv)

    rows = run_measure(cache_dir=args.cache_dir, es_hosts=args.es_hosts or None)
    text = format_markdown_table(rows)
    print(text)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
