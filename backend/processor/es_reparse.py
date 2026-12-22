"""Helpers for safe re-parse of already-indexed evidence (#667 AC-4)."""

from __future__ import annotations

import logging
from typing import Iterable

from elasticsearch import Elasticsearch

from processor.es_case_lifecycle import (
    case_filter,
    count_documents,
    resolve_concrete_indices,
    system_filter,
    wait_for_task,
)
from processor.identity_artifacts import get_case_name_for_es

logger = logging.getLogger(__name__)

# Parser names on ProcessedFile rows → Elasticsearch index or alias names to purge.
PARSER_NAME_TO_ES_TARGETS: dict[str, tuple[str, ...]] = {
    "evtx": ("evtx", "evtx-v2"),
    "mft": ("mft",),
    "mft2es": ("mft",),
    "usn": ("usnjrnl",),
    "registry": ("registry", "amcache", "shimcache"),
    "ual2es": ("ual", "useraccesslogging"),
    "console_history": ("powershell",),
    "shellbags2es": ("shellbags",),
    "prefetch2es": ("prefetch",),
    "lnk2es": ("lnk",),
    "jumplist2es": ("jumplist",),
    "logfile2es": ("logfile",),
    "iis2es": ("iis",),
    "memory2es": ("memory",),
    "activities_cache": ("activities_cache",),
    "activities_cache2es": ("activities_cache",),
    "defender": ("defender",),
    "mpenginedb": ("mpenginedb",),
    "network": ("network",),
    "identity": ("identity",),
}


def es_targets_for_parser(parser_name: str) -> tuple[str, ...]:
    key = (parser_name or "").strip().lower()
    return PARSER_NAME_TO_ES_TARGETS.get(key, ())


def concrete_indices_for_targets(es: Elasticsearch, targets: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for target in targets:
        for concrete in resolve_concrete_indices(es, target):
            if concrete not in seen and not concrete.startswith("."):
                seen.add(concrete)
                out.append(concrete)
    return out


def purge_system_parser_documents(
    es: Elasticsearch,
    *,
    case_name: str,
    system_name: str,
    parser_name: str,
    dry_run: bool = True,
) -> dict[str, int]:
    """Remove indexed documents for one system and parser artifact (dry-run by default)."""
    targets = es_targets_for_parser(parser_name)
    if not targets:
        raise ValueError(f"No Elasticsearch index mapping for parser_name={parser_name!r}")
    indices = concrete_indices_for_targets(es, targets)
    counts: dict[str, int] = {}
    for index in indices:
        query = {
            "bool": {
                "filter": [
                    case_filter(case_name),
                    system_filter(system_name),
                ]
            }
        }
        n = count_documents(es, index, query=query)
        counts[index] = max(0, n)
        if dry_run or n == 0:
            continue
        resp = es.delete_by_query(
            index=index,
            body={"query": query},
            wait_for_completion=False,
            conflicts="proceed",
            refresh=True,
        )
        task_id = resp.get("task")
        if task_id:
            wait_for_task(es, task_id, timeout_s=3600.0)
    return counts


def case_name_for_system(system) -> str:
    return get_case_name_for_es(system.organization)
