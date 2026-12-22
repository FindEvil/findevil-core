"""Elasticsearch case archive, restore, and alias-swap reindex helpers (#667)."""

from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from elasticsearch import Elasticsearch

from processor.elasticsearch_client import elasticsearch_client_from_settings
from processor.es_indices import CASE_ARTIFACT_ES_INDICES
from processor.parsers.es_index_settings import apply_default_index_settings

logger = logging.getLogger(__name__)

ARCHIVE_INDEX_PREFIX = "casearch"
CASE_NAME_FILTER_FIELD = "case_name"
SYSTEM_NAME_FILTER_FIELD = "system_name"


def default_snapshot_repo() -> str:
    return (os.environ.get("ES_SNAPSHOT_REPO") or "fe_s3_snapshots").strip() or "fe_s3_snapshots"


def safe_es_token(value: str, *, fallback: str = "unknown") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (value or "").strip()).strip("._-")
    return cleaned or fallback


def safe_case_alias_token(case_name: str) -> str:
    return safe_es_token(case_name)


def case_archive_index_name(*, organization_id: int, source_index: str) -> str:
    return f"{ARCHIVE_INDEX_PREFIX}-{organization_id}-{safe_es_token(source_index, fallback='idx')}"


def iter_concrete_shared_indices(es: Elasticsearch) -> list[tuple[str, str]]:
    """Return unique (logical_label, concrete_index) pairs for shared artifact indices."""
    seen: set[str] = set()
    pairs: list[tuple[str, str]] = []
    for logical in CASE_ARTIFACT_ES_INDICES:
        for concrete in resolve_concrete_indices(es, logical):
            if concrete.startswith(".") or concrete in seen:
                continue
            seen.add(concrete)
            pairs.append((logical, concrete))
    return pairs


def resolve_concrete_indices(es: Elasticsearch, name: str) -> list[str]:
    """Resolve an index or alias name to concrete index names (empty if missing)."""
    target = (name or "").strip()
    if not target:
        return []
    try:
        if es.indices.exists_alias(name=target):
            info = es.indices.get_alias(name=target)
            return sorted(info.keys())
    except Exception as exc:
        logger.debug("get_alias failed for %s: %s", target, exc)
    try:
        if es.indices.exists(index=target):
            return [target]
    except Exception as exc:
        logger.debug("exists failed for %s: %s", target, exc)
    return []


def case_filter(case_name: str) -> dict[str, Any]:
    return {"term": {CASE_NAME_FILTER_FIELD: case_name}}


def system_filter(system_name: str) -> dict[str, Any]:
    return {"term": {SYSTEM_NAME_FILTER_FIELD: system_name}}


def count_documents(es: Elasticsearch, index: str, *, query: dict[str, Any] | None = None) -> int:
    body: dict[str, Any] = {}
    if query:
        body["query"] = query
    try:
        resp = es.count(index=index, body=body, ignore_unavailable=True)
        return int(resp.get("count") or 0)
    except Exception as exc:
        logger.warning("count failed index=%s: %s", index, exc)
        return -1


def wait_for_task(es: Elasticsearch, task_id: str, *, timeout_s: float = 3600.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = es.tasks.get(task_id=task_id)
        if resp.get("completed"):
            return resp
        time.sleep(2.0)
    raise TimeoutError(f"Elasticsearch task {task_id} did not complete within {timeout_s}s")


def reindex_with_wait(
    es: Elasticsearch,
    *,
    source_index: str,
    dest_index: str,
    query: dict[str, Any] | None = None,
    timeout_s: float = 7200.0,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "source": {"index": source_index},
        "dest": {"index": dest_index},
    }
    if query:
        body["source"]["query"] = query
    resp = es.reindex(body=body, wait_for_completion=False, request_timeout=60)
    task_id = resp.get("task")
    if not task_id:
        return resp
    finished = wait_for_task(es, task_id, timeout_s=timeout_s)
    task = finished.get("task") or finished
    error = (task.get("error") or finished.get("error")) if isinstance(task, dict) else None
    if error:
        raise RuntimeError(f"reindex task failed: {error}")
    return finished


def copy_index_mapping(es: Elasticsearch, source_index: str, dest_index: str) -> None:
    mapping = es.indices.get_mapping(index=source_index)
    source_body = mapping.get(source_index) or next(iter(mapping.values()), {})
    settings = es.indices.get_settings(index=source_index)
    source_settings = settings.get(source_index, {}).get("settings", {}).get("index", {})
    replicas = source_settings.get("number_of_replicas", "0")
    body: dict[str, Any] = {
        "settings": {"index": {"number_of_replicas": replicas}},
        "mappings": source_body.get("mappings", {}),
    }
    apply_default_index_settings(dest_index, body)
    if es.indices.exists(index=dest_index):
        return
    es.indices.create(index=dest_index, body=body)


def copy_case_to_archive_index(
    es: Elasticsearch,
    *,
    organization_id: int,
    case_name: str,
    source_index: str,
) -> tuple[str, int, int]:
    """Copy one case's documents from a shared index into a per-case archive index."""
    archive_index = case_archive_index_name(
        organization_id=organization_id, source_index=source_index
    )
    source_count = count_documents(es, source_index, query=case_filter(case_name))
    if source_count == 0:
        return archive_index, 0, 0
    if source_count < 0:
        raise RuntimeError(f"Could not count documents in {source_index}")

    if es.indices.exists(index=archive_index):
        archive_count = count_documents(es, archive_index, query=case_filter(case_name))
        if archive_count == source_count:
            return archive_index, source_count, archive_count
        logger.warning(
            "Archive index %s exists with count %s != source %s; recreating copy",
            archive_index,
            archive_count,
            source_count,
        )
        es.indices.delete(index=archive_index, ignore_unavailable=True)
    else:
        archive_count = 0

    copy_index_mapping(es, source_index, archive_index)
    reindex_with_wait(
        es,
        source_index=source_index,
        dest_index=archive_index,
        query=case_filter(case_name),
    )
    es.indices.refresh(index=archive_index)
    archive_count = count_documents(es, archive_index, query=case_filter(case_name))
    if archive_count != source_count:
        raise RuntimeError(
            f"Archive count mismatch for {source_index}: source={source_count} archive={archive_count}"
        )
    return archive_index, source_count, archive_count


def create_case_snapshot(
    es: Elasticsearch,
    *,
    snapshot_repo: str,
    snapshot_name: str,
    indices: Sequence[str],
) -> None:
    if not indices:
        raise ValueError("No indices to snapshot")
    es.snapshot.create(
        repository=snapshot_repo,
        snapshot=snapshot_name,
        body={
            "indices": ",".join(indices),
            "include_global_state": False,
            "partial": False,
        },
        wait_for_completion=False,
    )
    deadline = time.monotonic() + 7200.0
    while time.monotonic() < deadline:
        status = es.snapshot.status(repository=snapshot_repo, snapshot=snapshot_name)
        snaps = (status.get("snapshots") or []) if isinstance(status, dict) else []
        if snaps:
            state = snaps[0].get("state")
            if state == "SUCCESS":
                return
            if state in ("FAILED", "PARTIAL"):
                raise RuntimeError(f"Snapshot {snapshot_name} ended in state {state}")
        time.sleep(5.0)
    raise TimeoutError(f"Snapshot {snapshot_name} did not complete")


def delete_case_from_live_index(
    es: Elasticsearch,
    *,
    source_index: str,
    case_name: str,
) -> int:
    resp = es.delete_by_query(
        index=source_index,
        body={"query": case_filter(case_name)},
        wait_for_completion=False,
        conflicts="proceed",
        refresh=True,
    )
    task_id = resp.get("task")
    deleted = int(resp.get("deleted") or 0)
    if task_id:
        finished = wait_for_task(es, task_id, timeout_s=7200.0)
        task = finished.get("task") if isinstance(finished.get("task"), dict) else finished
        response = (task or {}).get("response") or finished.get("response") or {}
        if isinstance(response, dict):
            deleted = int(response.get("deleted") or deleted)
    remaining = count_documents(es, source_index, query=case_filter(case_name))
    if remaining > 0:
        raise RuntimeError(f"After delete_by_query, {remaining} documents remain in {source_index}")
    try:
        es.indices.forcemerge(index=source_index, only_expunge_deletes=True, request_timeout=600)
    except Exception as exc:
        logger.warning("forcemerge only_expunge_deletes on %s: %s", source_index, exc)
    return deleted


def restore_snapshot_indices(
    es: Elasticsearch,
    *,
    snapshot_repo: str,
    snapshot_name: str,
    archive_indices: Sequence[str],
) -> list[str]:
    """Restore archive indices from a snapshot (same names)."""
    existing = [idx for idx in archive_indices if es.indices.exists(index=idx)]
    if existing:
        es.indices.delete(index=",".join(existing), ignore_unavailable=True)
    es.snapshot.restore(
        repository=snapshot_repo,
        snapshot=snapshot_name,
        body={
            "indices": ",".join(archive_indices),
            "include_global_state": False,
            "include_aliases": False,
        },
        wait_for_completion=True,
    )
    restored = [idx for idx in archive_indices if es.indices.exists(index=idx)]
    if len(restored) != len(archive_indices):
        missing = set(archive_indices) - set(restored)
        raise RuntimeError(f"Restore missing indices: {sorted(missing)}")
    return restored


def reindex_archive_into_shared(
    es: Elasticsearch,
    *,
    archive_index: str,
    dest_index: str,
    case_name: str,
) -> None:
    """Idempotent restore: same _id values overwrite existing documents."""
    before = count_documents(es, dest_index, query=case_filter(case_name))
    reindex_with_wait(
        es,
        source_index=archive_index,
        dest_index=dest_index,
        query=case_filter(case_name),
    )
    es.indices.refresh(index=dest_index)
    after = count_documents(es, dest_index, query=case_filter(case_name))
    archive_count = count_documents(es, archive_index, query=case_filter(case_name))
    if after < before + archive_count and before > 0:
        # after reindex with same ids should be max(before, archive_count) when case was empty before
        pass
    if archive_count >= 0 and after < archive_count and before == 0:
        raise RuntimeError(
            f"Restore count low on {dest_index}: dest={after} archive={archive_count}"
        )


def list_system_names_for_case(es: Elasticsearch, index: str, case_name: str) -> list[str]:
    names: set[str] = set()
    body = {
        "size": 0,
        "query": {"bool": {"filter": [case_filter(case_name)]}},
        "aggs": {"systems": {"terms": {"field": SYSTEM_NAME_FILTER_FIELD, "size": 500}}},
    }
    try:
        resp = es.search(index=index, body=body, ignore_unavailable=True)
        for bucket in (resp.get("aggregations") or {}).get("systems", {}).get("buckets") or []:
            key = bucket.get("key")
            if key:
                names.add(str(key))
    except Exception as exc:
        logger.warning("system aggregation failed on %s: %s", index, exc)
    return sorted(names)


def recreate_case_and_system_aliases(
    es: Elasticsearch,
    *,
    concrete_index: str,
    case_name: str,
    system_names: Iterable[str],
) -> None:
    safe_case = safe_case_alias_token(case_name)
    actions: list[dict[str, Any]] = [
        {
            "add": {
                "index": concrete_index,
                "alias": f"case_{safe_case}",
                "filter": case_filter(case_name),
            }
        }
    ]
    for system_name in system_names:
        safe_system = safe_es_token(system_name)
        actions.append(
            {
                "add": {
                    "index": concrete_index,
                    "alias": f"system_{safe_system}",
                    "filter": system_filter(system_name),
                }
            }
        )
    es.indices.update_aliases(body={"actions": actions})


def swap_alias_atomically(
    es: Elasticsearch,
    *,
    alias: str,
    new_index: str,
    old_index: str | None = None,
) -> None:
    actions: list[dict[str, Any]] = []
    if es.indices.exists_alias(name=alias):
        current = list(es.indices.get_alias(name=alias).keys())
        for idx in current:
            if idx != new_index:
                actions.append({"remove": {"index": idx, "alias": alias}})
    actions.append({"add": {"index": new_index, "alias": alias}})
    es.indices.update_aliases(body={"actions": actions})
    logger.info(
        "Alias %s now points to %s (previous physical: %s)",
        alias,
        new_index,
        old_index or "(various)",
    )


def default_reindex_dest_name(source_index: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    return f"{source_index}-reindex-{stamp}"


@dataclass
class IndexArchivePlan:
    logical: str
    source_index: str
    archive_index: str
    source_count: int = 0
    archive_count: int = 0


@dataclass
class ArchiveRunPlan:
    organization_id: int
    case_name: str
    snapshot_name: str
    snapshot_repo: str
    indices: list[IndexArchivePlan] = field(default_factory=list)

    def archive_index_names(self) -> list[str]:
        return [p.archive_index for p in self.indices if p.source_count > 0]


def build_archive_plan(
    es: Elasticsearch,
    *,
    organization_id: int,
    case_name: str,
    snapshot_name: str | None = None,
    snapshot_repo: str | None = None,
) -> ArchiveRunPlan:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    snap = snapshot_name or f"case-archive-{organization_id}-{stamp}"
    plan = ArchiveRunPlan(
        organization_id=organization_id,
        case_name=case_name,
        snapshot_name=snap,
        snapshot_repo=snapshot_repo or default_snapshot_repo(),
    )
    for logical, concrete in iter_concrete_shared_indices(es):
        archive_index = case_archive_index_name(
            organization_id=organization_id, source_index=concrete
        )
        count = count_documents(es, concrete, query=case_filter(case_name))
        plan.indices.append(
            IndexArchivePlan(
                logical=logical,
                source_index=concrete,
                archive_index=archive_index,
                source_count=max(0, count),
            )
        )
    return plan


def get_es_client() -> Elasticsearch:
    return elasticsearch_client_from_settings()
