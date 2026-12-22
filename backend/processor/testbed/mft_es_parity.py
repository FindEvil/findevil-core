"""ES-level parity for MFT CSV vs ocsf-bulk paths (#339 AC4 / #354).

Indexes both paths into two local indices and compares ``_count``, mapping
stability, and typed hit counts. Public / synthetic fixtures only
(``contoso`` / ``WS-01``). Content-free stdout table for the PR.

The ocsf-bulk path forwards string ``_source`` bodies into
``helpers.streaming_bulk`` (same as production) — no ``json.loads`` of the body.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Optional

from processor.parsers.mft.mft2es import (
    MFT_INTERCHANGE_CSV,
    MFT_INTERCHANGE_OCSF_BULK,
    MFTParser,
)
from processor.testbed.mft_action_parity import (
    CASE_NAME,
    SYSTEM_NAME,
    actions_from_csv_text,
    require_fe_mft,
    run_fe_mft_csv,
    run_fe_mft_ocsf_bulk,
)
from processor.testbed.mft_amplifier import (
    ensure_amplified_mft,
    load_public_e2e_mft,
)
from processor.testbed.mft_fixtures import build_action_parity_fixtures


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


INDEX_CSV = "mft_ac4_csv"
INDEX_BULK = "mft_ac4_ocsf_bulk"

QUERIES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("class_uid:1001", {"term": {"class_uid": 1001}}),
    ("unmapped.is_ads:true", {"term": {"unmapped.is_ads": True}}),
    ("unmapped.zone_id:3", {"term": {"unmapped.zone_id": "3"}}),
    (
        "file.created_time range",
        {
            "range": {
                "file.created_time": {
                    "gte": "1970-01-01T00:00:00Z",
                    "lte": "2100-01-01T00:00:00Z",
                }
            }
        },
    ),
)


def _es_client(hosts: str):
    from processor.elasticsearch_client import create_elasticsearch_client

    return create_elasticsearch_client(hosts.split(","), request_timeout=120)


def _hit_total(resp: dict[str, Any]) -> int:
    total = resp.get("hits", {}).get("total", 0)
    if isinstance(total, dict):
        return int(total.get("value") or 0)
    return int(total or 0)


def _actions_from_ocsf_bulk_wire(stream_text: str) -> list[dict[str, Any]]:
    """Production-shaped actions: ``_source`` stays a pre-serialized string."""
    return list(MFTParser()._iter_actions_from_ocsf_bulk(io.StringIO(stream_text)))


def _index_actions(es, index: str, actions: list[dict[str, Any]], mapping: dict) -> int:
    """Bulk-index actions; leave ``_source`` as str or dict (no loads/dumps)."""
    from elasticsearch import helpers

    if es.indices.exists(index=index):
        es.indices.delete(index=index, ignore=[404])
    body = {"mappings": mapping["mappings"]}
    es.indices.create(index=index, body=body)
    prepared = [
        {
            "_index": index,
            "_id": action["_id"],
            "_source": action["_source"],
        }
        for action in actions
    ]
    ok = 0
    for success, _item in helpers.streaming_bulk(
        es,
        prepared,
        chunk_size=500,
        raise_on_error=False,
        yield_ok=True,
        request_timeout=120,
    ):
        if success:
            ok += 1
    es.indices.refresh(index=index)
    return ok


def _mapping_fingerprint(mapping_resp: dict[str, Any], index: str) -> str:
    props = mapping_resp.get(index, {}).get("mappings", {}).get("properties", {})
    # Stable subset: top-level field names + types (ignore meta noise).
    slim = {
        name: (spec.get("type") if isinstance(spec, dict) else None)
        for name, spec in sorted(props.items())
    }
    return json.dumps(slim, sort_keys=True, separators=(",", ":"))


def run_parity(
    *,
    es_hosts: str,
    mft_path: Path,
    dump_path: Optional[Path] = None,
    threads: int = 1,
) -> dict[str, Any]:
    dump = dump_path or require_fe_mft()
    csv_out, csv_err, csv_code = run_fe_mft_csv(dump, mft_path, threads=threads)
    if csv_code != 0:
        raise RuntimeError(f"csv dump exited {csv_code}: {csv_err[-500:]}")
    bulk_out, bulk_err, bulk_code = run_fe_mft_ocsf_bulk(
        dump,
        mft_path,
        threads=threads,
        case_name=CASE_NAME,
        system_name=SYSTEM_NAME,
    )
    if bulk_code != 0:
        raise RuntimeError(f"ocsf-bulk dump exited {bulk_code}: {bulk_err[-500:]}")

    csv_actions = actions_from_csv_text(csv_out, case_name=CASE_NAME, system_name=SYSTEM_NAME)
    # Wire path: string _source only (no body json.loads).
    bulk_actions = _actions_from_ocsf_bulk_wire(bulk_out)
    if bulk_actions and not isinstance(bulk_actions[0].get("_source"), str):
        raise RuntimeError("ocsf-bulk wire actions must keep _source as a string")

    parser = MFTParser()
    mapping = parser.get_index_mapping()
    from processor.parsers.search_blob import merge_search_blob_mapping

    merge_search_blob_mapping(mapping)

    es = _es_client(es_hosts)
    if not es.ping():
        raise RuntimeError(f"Elasticsearch not reachable at {es_hosts}")

    csv_indexed = _index_actions(es, INDEX_CSV, csv_actions, mapping)
    bulk_indexed = _index_actions(es, INDEX_BULK, bulk_actions, mapping)

    csv_count = int(es.count(index=INDEX_CSV)["count"])
    bulk_count = int(es.count(index=INDEX_BULK)["count"])

    csv_map = es.indices.get_mapping(index=INDEX_CSV)
    bulk_map = es.indices.get_mapping(index=INDEX_BULK)
    map_csv = _mapping_fingerprint(csv_map, INDEX_CSV)
    map_bulk = _mapping_fingerprint(bulk_map, INDEX_BULK)

    query_rows = []
    for label, query in QUERIES:
        csv_hits = _hit_total(es.search(index=INDEX_CSV, body={"query": query, "size": 0}))
        bulk_hits = _hit_total(es.search(index=INDEX_BULK, body={"query": query, "size": 0}))
        query_rows.append(
            {
                "query": label,
                "csv_hits": csv_hits,
                "ocsf_bulk_hits": bulk_hits,
                "equal": csv_hits == bulk_hits,
            }
        )

    return {
        "mft_bytes": mft_path.stat().st_size,
        "fixture": str(mft_path.name),
        "csv_actions": len(csv_actions),
        "ocsf_bulk_actions": len(bulk_actions),
        "csv_indexed": csv_indexed,
        "ocsf_bulk_indexed": bulk_indexed,
        "csv_count": csv_count,
        "ocsf_bulk_count": bulk_count,
        "counts_equal": csv_count == bulk_count,
        "mapping_equal": map_csv == map_bulk,
        "queries": query_rows,
        "interchange_labels": {
            "csv": MFT_INTERCHANGE_CSV,
            "stream": MFT_INTERCHANGE_OCSF_BULK,
        },
    }


def format_table(report: dict[str, Any]) -> str:
    lines = [
        "| Check | CSV index | ocsf-bulk index | Equal |",
        "| --- | ---: | ---: | --- |",
        (
            f"| `_count` | {report['csv_count']} | {report['ocsf_bulk_count']} | "
            f"{'yes' if report['counts_equal'] else 'NO'} |"
        ),
        (
            f"| `_mapping` fingerprint | (stable) | (stable) | "
            f"{'yes' if report['mapping_equal'] else 'NO'} |"
        ),
    ]
    for row in report["queries"]:
        lines.append(
            f"| `{row['query']}` hits | {row['csv_hits']} | {row['ocsf_bulk_hits']} | "
            f"{'yes' if row['equal'] else 'NO'} |"
        )
    lines.append("")
    lines.append(
        f"Fixture `{report.get('fixture', '?')}` ({report['mft_bytes']} bytes); "
        f"actions CSV={report['csv_actions']} ocsf-bulk={report['ocsf_bulk_actions']}; "
        "placeholders contoso / WS-01. ocsf-bulk indexed with string `_source`."
    )
    return "\n".join(lines)


def _resolve_fixture(root: Path, cache: Path, *, kind: str, target_bytes: int) -> Path:
    if kind == "ads-motw":
        fixtures = build_action_parity_fixtures(cache / "synthetic")
        path = fixtures.get("ads_motw_contoso")
        if path is None or not path.is_file():
            raise FileNotFoundError("ads_motw_contoso synthetic fixture missing")
        return path
    raw = load_public_e2e_mft(root)
    if target_bytes and target_bytes > 0:
        return ensure_amplified_mft(source=raw, target_size=target_bytes, cache_dir=cache)
    mft_path = cache / "public-e2e.mft"
    mft_path.write_bytes(raw)
    return mft_path


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--es-hosts",
        default=os.environ.get("ELASTICSEARCH_HOSTS", "http://127.0.0.1:9200"),
    )
    parser.add_argument(
        "--fixture",
        choices=("ads-motw", "public"),
        default="ads-motw",
        help="ads-motw = synthetic ADS+Zone.Identifier MotW (non-vacuous typed queries); "
        "public = e2e zip $MFT (optionally amplified).",
    )
    parser.add_argument(
        "--target-bytes",
        type=int,
        default=0,
        help="With --fixture public: amplify to this size before comparing.",
    )
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    root = _repo_root()
    cache = root / ".cache" / "mft-ac4"
    cache.mkdir(parents=True, exist_ok=True)
    mft_path = _resolve_fixture(root, cache, kind=args.fixture, target_bytes=args.target_bytes)

    t0 = time.perf_counter()
    report = run_parity(
        es_hosts=args.es_hosts,
        mft_path=mft_path,
        threads=args.threads,
    )
    report["wall_s"] = round(time.perf_counter() - t0, 3)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_table(report))
    ok = (
        report["counts_equal"]
        and report["mapping_equal"]
        and all(q["equal"] for q in report["queries"])
        and all(
            # MotW fixture must exercise ADS / zone queries (non-zero).
            (row["csv_hits"] > 0 and row["ocsf_bulk_hits"] > 0)
            if args.fixture == "ads-motw"
            and row["query"] in ("unmapped.is_ads:true", "unmapped.zone_id:3")
            else True
            for row in report["queries"]
        )
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
