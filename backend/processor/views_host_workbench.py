"""Host Workbench API endpoints: overview/timeline summary and Postgres HostProcess queries."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from django.db.models import Count, F, Q, Sum
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .acquisition_parse_summary import reconcile_parsing_state_for_read
from .host_processes import (
    FINDINGS_INDEX,
    SOURCE_LABELS,
    _coerce_dt,
    _default_es_client,
    _safe_index_exists,
    candidate_system_names,
    sync_host_processes,
)
from .identity_artifacts import get_case_name_for_es
from .models import (
    AcquisitionJob,
    FileVaultFile,
    HostProcess,
    ProcessedFile,
    RecordTag,
    System,
)
from .serializers import SystemSerializer
from .tenant_permissions import check_system_access

logger = logging.getLogger(__name__)

_SEVERITY_LABELS: dict[int, str] = {
    1: "informational",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
    6: "fatal",
}

_UNDATED_CUTOFF = datetime(1975, 1, 1, tzinfo=timezone.utc)


def _serialize_host_process(row: HostProcess) -> dict[str, Any]:
    return {
        "id": row.id,
        "system_id": row.system_id,
        "process_key": row.process_key,
        "name": row.name,
        "path": row.path,
        "sha256": row.sha256,
        "sha1": row.sha1,
        "md5": row.md5,
        "publisher": row.publisher,
        "sources": row.sources or [],
        "source_labels": [SOURCE_LABELS.get(s, s) for s in (row.sources or [])],
        "source_counts": row.source_counts or {},
        "execution_count": row.execution_count,
        "first_seen": row.first_seen.isoformat() if row.first_seen else None,
        "last_seen": row.last_seen.isoformat() if row.last_seen else None,
        "users": row.users or [],
        "parent_processes": row.parent_processes or [],
        "command_lines": row.command_lines or [],
        "pid_instances": row.pid_instances or [],
        "is_lolbin": row.is_lolbin,
        "detection_count": row.detection_count,
        "tagged_malicious": row.tagged_malicious,
        "tagged_suspicious": row.tagged_suspicious,
        "has_pid_tree": bool(row.pid_instances),
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def _host_detections_summary(
    es,
    case_name: str,
    system_names: list[str],
) -> tuple[int, dict[str, int], list[dict[str, Any]]]:
    total = 0
    by_sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    top: list[dict[str, Any]] = []
    if not case_name or not system_names or not _safe_index_exists(es, FINDINGS_INDEX):
        return total, by_sev, top
    try:
        resp = es.search(
            index=FINDINGS_INDEX,
            size=15,
            body={
                "track_total_hits": True,
                "query": {
                    "bool": {
                        "filter": [
                            {"term": {"case_name": case_name}},
                            {"terms": {"system_name": system_names}},
                        ]
                    }
                },
                "sort": [{"severity_id": "desc"}, {"time": {"order": "desc", "missing": "_last"}}],
                "aggs": {"by_sev": {"terms": {"field": "severity_id", "size": 10}}},
                "_source": [
                    "time",
                    "@timestamp",
                    "severity_id",
                    "finding_info",
                    "message",
                    "metadata.event_code",
                    "metadata.log_name",
                    "unmapped.rule_level",
                    "unmapped.channel",
                    "unmapped.source_index",
                    "unmapped.source_doc_id",
                    "unmapped.artifact_type",
                ],
            },
        )
        total = int((resp.get("hits", {}).get("total") or {}).get("value") or 0)
        for b in resp.get("aggregations", {}).get("by_sev", {}).get("buckets", []):
            sev_name = _SEVERITY_LABELS.get(int(b["key"]), "informational")
            if sev_name == "fatal":
                sev_name = "critical"
            by_sev[sev_name] = by_sev.get(sev_name, 0) + int(b.get("doc_count") or 0)
        for hit in resp.get("hits", {}).get("hits", []):
            src = hit.get("_source") or {}
            fi = src.get("finding_info") or {}
            unmapped = src.get("unmapped") or {}
            meta = src.get("metadata") or {}
            sev_id = int(src.get("severity_id") or 1)
            level = str(
                unmapped.get("rule_level") or _SEVERITY_LABELS.get(sev_id, "informational")
            ).lower()
            dt = _coerce_dt(src.get("time"), src.get("@timestamp"))
            top.append(
                {
                    "id": hit.get("_id"),
                    "es_index": hit.get("_index"),
                    "title": fi.get("title") or src.get("message") or "Detection Finding",
                    "description": fi.get("desc") or src.get("message") or "",
                    "severity_id": sev_id,
                    "severity": level,
                    "timestamp": dt.isoformat() if dt else None,
                    "channel": unmapped.get("channel") or meta.get("log_name") or "",
                    "event_code": meta.get("event_code") or "",
                    "artifact_type": unmapped.get("artifact_type")
                    or unmapped.get("source_index")
                    or "detection",
                    "source_doc_id": unmapped.get("source_doc_id") or "",
                }
            )
    except Exception:
        logger.debug("Host workbench detections query failed", exc_info=True)
    return total, by_sev, top


def _host_timeline_events(
    es,
    system: System,
    system_names: list[str],
    top_detections: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    tag_qs = RecordTag.objects.filter(
        organization_id=system.organization_id,
        system_name__in=system_names,
    )
    tagged_counts = {"m": 0, "s": 0, "g": 0}
    for row in tag_qs.values("tag").annotate(c=Count("id")):
        if row["tag"] in tagged_counts:
            tagged_counts[row["tag"]] = int(row["c"] or 0)

    tag_rows = list(tag_qs.order_by("-event_timestamp", "-id")[:100])
    hydrated: dict[tuple[str, str], dict[str, Any]] = {}
    if tag_rows:
        try:
            docs = [{"_index": t.es_index, "_id": t.es_doc_id} for t in tag_rows]
            mget = es.mget(
                body={"docs": docs},
                _source=[
                    "time",
                    "@timestamp",
                    "type",
                    "message",
                    "process",
                    "file",
                    "actor",
                    "metadata.event_code",
                    "metadata.log_name",
                    "unmapped.channel",
                    "unmapped.event_id",
                    "finding_info.title",
                    "dst_endpoint",
                    "src_endpoint",
                ],
            )
            for t, item in zip(tag_rows, mget.get("docs", []), strict=False):
                if item.get("found"):
                    hydrated[(t.es_index, t.es_doc_id)] = item.get("_source") or {}
        except Exception:
            logger.debug("Failed to hydrate RecordTag docs for system=%s", system.id, exc_info=True)

    dated: list[dict[str, Any]] = []
    undated: list[dict[str, Any]] = []

    for t in tag_rows:
        src = hydrated.get((t.es_index, t.es_doc_id), {})
        dt = t.event_timestamp or _coerce_dt(src.get("time"), src.get("@timestamp"))
        proc = src.get("process") if isinstance(src.get("process"), dict) else {}
        fobj = src.get("file") if isinstance(src.get("file"), dict) else {}
        meta = src.get("metadata") if isinstance(src.get("metadata"), dict) else {}
        fi = src.get("finding_info") if isinstance(src.get("finding_info"), dict) else {}
        title = (
            fi.get("title")
            or src.get("message")
            or proc.get("command_line")
            or proc.get("cmd_line")
            or proc.get("name")
            or fobj.get("path")
            or fobj.get("name")
            or f"{t.es_index} record"
        )
        item = {
            "id": f"tag:{t.id}",
            "kind": "tagged",
            "tag": t.tag,
            "severity": None,
            "artifact_type": src.get("type") or t.es_index,
            "es_index": t.es_index,
            "es_doc_id": t.es_doc_id,
            "timestamp": dt.isoformat() if dt else None,
            "title": str(title)[:240],
            "channel": (src.get("unmapped") or {}).get("channel") or meta.get("log_name") or "",
            "event_code": meta.get("event_code") or "",
            "details": {
                "process_name": proc.get("name") or "",
                "command_line": proc.get("command_line") or proc.get("cmd_line") or "",
                "file_path": fobj.get("path") or "",
                "user": ((src.get("actor") or {}).get("user") or {}).get("name") or "",
                "src_ip": (src.get("src_endpoint") or {}).get("ip") or "",
                "dst_ip": (src.get("dst_endpoint") or {}).get("ip") or "",
                "message": str(src.get("message") or "")[:1000],
            },
        }
        if dt is None or dt < _UNDATED_CUTOFF:
            undated.append(item)
        else:
            dated.append(item)

    for det in top_detections:
        sev = (det.get("severity") or "").lower()
        if sev not in ("critical", "high", "medium"):
            continue
        dt_str = det.get("timestamp")
        dt = None
        if isinstance(dt_str, str):
            try:
                dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
            except ValueError:
                dt = None
        item = {
            "id": f"det:{det['id']}",
            "kind": "detection",
            "tag": None,
            "severity": sev,
            "artifact_type": det.get("artifact_type") or "detection",
            "es_index": det.get("es_index") or FINDINGS_INDEX,
            "es_doc_id": det.get("id") or "",
            "timestamp": dt.isoformat() if dt else None,
            "title": det.get("title") or "Detection Finding",
            "channel": det.get("channel") or "",
            "event_code": det.get("event_code") or "",
            "details": {
                "description": det.get("description") or "",
                "source_doc_id": det.get("source_doc_id") or "",
            },
        }
        if dt is None or dt < _UNDATED_CUTOFF:
            undated.append(item)
        else:
            dated.append(item)

    dated.sort(key=lambda x: x["timestamp"] or "", reverse=True)
    return dated[:120], undated[:50], tagged_counts


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_workbench(request, system_id):
    """GET /api/systems/<system_id>/workbench/ — single-host cockpit summary."""
    if denied := check_system_access(request, system_id, "system_workbench"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    reconcile_parsing_state_for_read(system_id)
    system.refresh_from_db()

    case_name = get_case_name_for_es(system.organization)
    system_names = candidate_system_names(system)
    es = _default_es_client()

    # Artifact coverage from ProcessedFile
    pf_qs = ProcessedFile.objects.filter(system=system)
    coverage_rows = (
        pf_qs.values("file_type")
        .annotate(
            files_count=Count("id"),
            records_processed=Sum("records_processed"),
            completed_count=Count("id", filter=Q(status="COMPLETED")),
            failed_count=Count("id", filter=Q(status="FAILED")),
        )
        .order_by("-records_processed", "file_type")
    )
    artifact_coverage = []
    total_raw_records = 0
    processed_files_total = 0
    for row in coverage_rows:
        recs = int(row["records_processed"] or 0)
        fcnt = int(row["files_count"] or 0)
        comp = int(row["completed_count"] or 0)
        fail = int(row["failed_count"] or 0)
        total_raw_records += recs
        processed_files_total += fcnt
        latest_status = (
            "FAILED"
            if fail == fcnt and fcnt > 0
            else "PARTIAL"
            if fail > 0
            else "COMPLETED"
            if comp == fcnt and fcnt > 0
            else "PENDING"
        )
        artifact_coverage.append(
            {
                "file_type": row["file_type"] or "unknown",
                "files_count": fcnt,
                "records_processed": recs,
                "completed_count": comp,
                "failed_count": fail,
                "latest_status": latest_status,
            }
        )

    proc_qs = HostProcess.objects.filter(system=system)
    processes_total = proc_qs.count()
    processes_lolbin = proc_qs.filter(is_lolbin=True).count()
    notable_processes = [
        _serialize_host_process(p)
        for p in proc_qs.order_by(
            "-tagged_malicious",
            "-detection_count",
            "-tagged_suspicious",
            "-is_lolbin",
            "-execution_count",
            "name",
        )[:8]
    ]

    filevault_total = FileVaultFile.objects.filter(system=system).count()
    acquisitions_total = AcquisitionJob.objects.filter(system=system).count()

    det_total, det_by_sev, top_detections = _host_detections_summary(es, case_name, system_names)
    timeline_events, undated_events, tagged_counts = _host_timeline_events(
        es, system, system_names, top_detections
    )

    return Response(
        {
            "system": SystemSerializer(system).data,
            "kpis": {
                "detections_total": det_total,
                "detections_by_severity": det_by_sev,
                "processes_total": processes_total,
                "processes_lolbin": processes_lolbin,
                "filevault_total": filevault_total,
                "acquisitions_total": acquisitions_total,
                "processed_files_total": processed_files_total,
                "tagged_counts": tagged_counts,
                "total_raw_es_records": total_raw_records,
            },
            "artifact_coverage": artifact_coverage,
            "top_detections": top_detections[:10],
            "notable_processes": notable_processes,
            "timeline_events": timeline_events,
            "undated_events": undated_events,
            "undated_count": len(undated_events),
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_processes(request, system_id):
    """GET /api/systems/<system_id>/processes/ — filterable Postgres HostProcess list."""
    if denied := check_system_access(request, system_id, "system_processes"):
        return denied
    try:
        system = System.objects.get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    base_qs = HostProcess.objects.filter(system=system)
    # Summary over the entire host process inventory (stable while filtering)
    total_all = base_qs.count()
    lolbin_count = base_qs.filter(is_lolbin=True).count()
    with_cmdline_count = base_qs.exclude(command_lines=[]).count()
    with_pid_tree_count = base_qs.exclude(pid_instances=[]).count()
    tagged_count = base_qs.filter(
        Q(tagged_malicious__gt=0) | Q(tagged_suspicious__gt=0) | Q(detection_count__gt=0)
    ).count()
    by_source: dict[str, int] = {}
    for sources_list in base_qs.values_list("sources", flat=True):
        if isinstance(sources_list, list):
            for s in sources_list:
                by_source[s] = by_source.get(s, 0) + 1

    qs = base_qs
    q = (request.GET.get("q") or "").strip()
    if q:
        qs = qs.filter(
            Q(name__icontains=q)
            | Q(path__icontains=q)
            | Q(publisher__icontains=q)
            | Q(sha256__icontains=q)
            | Q(sha1__icontains=q)
            | Q(command_lines__icontains=q)
            | Q(users__icontains=q)
        )

    source = (request.GET.get("source") or "").strip()
    if source and source != "all":
        qs = qs.filter(sources__contains=[source])

    if (request.GET.get("lolbin") or "").lower() in ("1", "true", "yes"):
        qs = qs.filter(is_lolbin=True)

    if (request.GET.get("has_cmdline") or "").lower() in ("1", "true", "yes"):
        qs = qs.exclude(command_lines=[])

    if (request.GET.get("tagged") or "").lower() in ("1", "true", "yes"):
        qs = qs.filter(
            Q(tagged_malicious__gt=0) | Q(tagged_suspicious__gt=0) | Q(detection_count__gt=0)
        )

    if (request.GET.get("has_pid_tree") or "").lower() in ("1", "true", "yes"):
        qs = qs.exclude(pid_instances=[])

    sort_param = (request.GET.get("sort") or "-last_seen").strip()
    if sort_param == "name":
        qs = qs.order_by("name", "path")
    elif sort_param == "-name":
        qs = qs.order_by("-name", "path")
    elif sort_param == "-execution_count":
        qs = qs.order_by("-execution_count", "name")
    elif sort_param == "first_seen":
        qs = qs.order_by(F("first_seen").asc(nulls_last=True), "name")
    elif sort_param == "-first_seen":
        qs = qs.order_by(F("first_seen").desc(nulls_last=True), "name")
    elif sort_param == "-suspicious":
        qs = qs.order_by(
            "-tagged_malicious",
            "-detection_count",
            "-tagged_suspicious",
            "-is_lolbin",
            "-execution_count",
            "name",
        )
    else:
        qs = qs.order_by(F("last_seen").desc(nulls_last=True), "-execution_count", "name")

    try:
        page = max(1, int(request.GET.get("page") or 1))
    except (TypeError, ValueError):
        page = 1
    try:
        page_size = min(200, max(1, int(request.GET.get("page_size") or 50)))
    except (TypeError, ValueError):
        page_size = 50

    filtered_count = qs.count()
    offset = (page - 1) * page_size
    rows = list(qs[offset : offset + page_size])

    return Response(
        {
            "processes": [_serialize_host_process(r) for r in rows],
            "pagination": {
                "count": filtered_count,
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, (filtered_count + page_size - 1) // page_size),
            },
            "summary": {
                "total": total_all,
                "lolbin_count": lolbin_count,
                "with_cmdline_count": with_cmdline_count,
                "with_pid_tree_count": with_pid_tree_count,
                "tagged_count": tagged_count,
                "by_source": by_source,
            },
        }
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def system_processes_sync(request, system_id):
    """POST /api/systems/<system_id>/processes/sync/ — re-sync HostProcess rows from ES."""
    if denied := check_system_access(request, system_id, "system_processes_sync"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    result = sync_host_processes(system)
    return Response(result)
