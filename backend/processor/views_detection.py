"""Org-scoped Detection autorun and findings APIs."""

from __future__ import annotations

import logging

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.models import DetectionGroup, DetectionRun, Organization, System
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.parsers.detection.finding_builder import (
    attach_contributing_signals,
    finding_to_api_summary,
    lookup_detection_for_rule_id,
    signal_to_api_summary,
    truncate_text,
)
from processor.parsers.detection.findings_es import (
    FINDINGS_INDEX_ALIAS,
    ensure_findings_index_and_alias,
)
from processor.parsers.detection.signals_es import (
    SIGNALS_INDEX_ALIAS,
    ensure_signals_index_and_alias,
)
from processor.serializers_detection import DetectionGroupSerializer, DetectionRunSerializer
from processor.tenant_permissions import check_org_access
from processor.user_artifacts import get_case_name_for_es

logger = logging.getLogger(__name__)

MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 25


def _paginate(request) -> tuple[int, int]:
    try:
        page = max(1, int(request.GET.get("page", 1)))
    except (TypeError, ValueError):
        page = 1
    try:
        page_size = min(MAX_PAGE_SIZE, max(1, int(request.GET.get("page_size", DEFAULT_PAGE_SIZE))))
    except (TypeError, ValueError):
        page_size = DEFAULT_PAGE_SIZE
    return page, page_size


def _build_findings_es_query(case_name: str, request) -> tuple[dict, list]:
    filters: list = [
        {"term": {"case_name": case_name}},
        {"term": {"type": "detection_finding"}},
        # Raw signal-tier rows must never appear in the default Findings list (SC-4).
        {"bool": {"must_not": [{"term": {"unmapped.finding_kind": "signal"}}]}},
    ]

    system_name = (request.GET.get("system_name") or "").strip()
    if system_name:
        filters.append({"term": {"system_name": system_name}})

    rule_id = (request.GET.get("rule_id") or "").strip()
    if rule_id:
        filters.append({"term": {"unmapped.rule_id": rule_id}})

    severity_min = request.GET.get("severity_id_min")
    if severity_min is not None:
        try:
            filters.append({"range": {"severity_id": {"gte": int(severity_min)}}})
        except (TypeError, ValueError):
            pass

    since = request.GET.get("since")
    until = request.GET.get("until")
    if since or until:
        time_range: dict = {}
        if since:
            time_range["gte"] = since
        if until:
            time_range["lte"] = until
        filters.append({"range": {"@timestamp": time_range}})

    sort_param = (request.GET.get("sort") or "-time").strip()
    if sort_param in ("time", "@timestamp"):
        sort = [{sort_param: {"order": "asc"}}]
    else:
        sort = [{"time": {"order": "desc"}}, {"@timestamp": {"order": "desc"}}]

    return {"bool": {"filter": filters}}, sort


def _build_signals_es_query(
    *,
    case_name: str,
    organization_id: int,
    request,
) -> tuple[dict, list]:
    system_name = (request.GET.get("system_name") or "").strip()
    if not system_name:
        raise ValueError("system_name is required")

    filters: list = [
        {"term": {"case_name": case_name}},
        {"term": {"system_name": system_name}},
        {"term": {"organization": int(organization_id)}},
    ]

    rule_id = (request.GET.get("rule_id") or "").strip()
    if rule_id:
        filters.append({"term": {"rule_id": rule_id}})

    since = request.GET.get("since")
    until = request.GET.get("until")
    if since or until:
        time_range: dict = {}
        if since:
            time_range["gte"] = since
        if until:
            time_range["lte"] = until
        filters.append({"range": {"@timestamp": time_range}})

    sort_param = (request.GET.get("sort") or "-time").strip()
    if sort_param in ("time", "@timestamp"):
        sort = [{sort_param: {"order": "asc"}}]
    else:
        sort = [{"time": {"order": "desc"}}, {"@timestamp": {"order": "desc"}}]

    return {"bool": {"filter": filters}}, sort


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def org_detection_groups(request, organization_id):
    if denied := check_org_access(request, organization_id, "org_detection_groups"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        groups = DetectionGroup.objects.filter(organization=org).order_by("name")
        serializer = DetectionGroupSerializer(groups, many=True)
        return Response({"groups": serializer.data})

    name = (request.data.get("name") or "").strip()
    if not name:
        return Response({"error": "name is required"}, status=status.HTTP_400_BAD_REQUEST)
    description = (request.data.get("description") or "").strip()
    group = DetectionGroup.objects.create(
        name=name,
        description=description,
        organization=org,
        autorun_enabled=False,
        created_by=request.user,
    )
    detection_ids = request.data.get("detection_ids") or []
    if detection_ids:
        from processor.models import Detection

        group.detections.set(Detection.objects.filter(id__in=detection_ids))
    return Response(
        {"group": DetectionGroupSerializer(group).data},
        status=status.HTTP_201_CREATED,
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def org_detection_group_toggle(request, organization_id, group_id):
    if denied := check_org_access(request, organization_id, "org_detection_group_toggle"):
        return denied
    try:
        group = DetectionGroup.objects.get(id=group_id, organization_id=organization_id)
    except DetectionGroup.DoesNotExist:
        return Response({"error": "Group not found"}, status=status.HTTP_404_NOT_FOUND)

    group.autorun_enabled = not group.autorun_enabled
    group.save(update_fields=["autorun_enabled", "updated_at"])
    return Response({"group": DetectionGroupSerializer(group).data})


@api_view(["DELETE"])
@permission_classes([IsAuthenticated])
def org_detection_group_delete(request, organization_id, group_id):
    if denied := check_org_access(request, organization_id, "org_detection_group_delete"):
        return denied
    deleted, _ = DetectionGroup.objects.filter(
        id=group_id, organization_id=organization_id
    ).delete()
    if not deleted:
        return Response({"error": "Group not found"}, status=status.HTTP_404_NOT_FOUND)
    return Response({"message": "Group deleted"})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def org_detection_findings_list(request, organization_id):
    if denied := check_org_access(request, organization_id, "org_detection_findings_list"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    page, page_size = _paginate(request)
    case_name = get_case_name_for_es(org)
    query, sort = _build_findings_es_query(case_name, request)
    es = elasticsearch_client_from_settings()
    ensure_findings_index_and_alias(es)

    from_offset = (page - 1) * page_size
    try:
        resp = es.search(
            index=FINDINGS_INDEX_ALIAS,
            body={"from": from_offset, "size": page_size, "query": query, "sort": sort},
            timeout="30s",
        )
    except Exception as exc:
        logger.exception("Findings search failed: %s", exc)
        return Response({"error": "Search failed"}, status=status.HTTP_503_SERVICE_UNAVAILABLE)

    hits = resp.get("hits", {}).get("hits") or []
    total_obj = resp.get("hits", {}).get("total")
    if isinstance(total_obj, dict):
        total = total_obj.get("value", 0)
    else:
        total = int(total_obj or 0)

    findings = [
        finding_to_api_summary(hit.get("_source") or {}, hit.get("_id") or "") for hit in hits
    ]
    attach_contributing_signals(es, case_name=case_name, summaries=findings)
    return Response(
        {
            "page": page,
            "page_size": page_size,
            "total": total,
            "findings": findings,
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def org_detection_finding_detail(request, organization_id, finding_id):
    if denied := check_org_access(request, organization_id, "org_detection_finding_detail"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    case_name = get_case_name_for_es(org)
    es = elasticsearch_client_from_settings()
    ensure_findings_index_and_alias(es)

    try:
        resp = es.get(index=FINDINGS_INDEX_ALIAS, id=finding_id)
    except Exception:
        return Response({"error": "Finding not found"}, status=status.HTTP_404_NOT_FOUND)

    source = resp.get("_source") or {}
    if source.get("case_name") != case_name:
        return Response({"error": "Finding not found"}, status=status.HTTP_404_NOT_FOUND)

    unmapped = source.get("unmapped") or {}
    finding_info = source.get("finding_info") or {}
    details = unmapped.get("details") or finding_info.get("desc") or ""
    summary = finding_to_api_summary(source, finding_id)
    attach_contributing_signals(es, case_name=case_name, summaries=[summary])
    summary["details"] = truncate_text(str(details), 2048)
    summary["source"] = {
        "index": unmapped.get("source_index") or "evtx",
        "doc_id": unmapped.get("source_doc_id") or "",
        "original_event_uid": (source.get("metadata") or {}).get("original_event_uid")
        or unmapped.get("record_id")
        or "",
    }
    # Resolve System id for SentinelOne threat file fetch into FileVault.
    if summary.get("engine") == "sentinelone":
        agent_id = str(unmapped.get("edr_agent_id") or "").strip()
        system_id = None
        if agent_id:
            for system in System.objects.filter(organization_id=organization_id).only(
                "id", "system_metadata"
            ):
                meta = system.system_metadata or {}
                if str(meta.get("edr_system_id") or "").strip() == agent_id and meta.get(
                    "edr_platform"
                ) in ("SentinelOne", "SentinelOneConnector"):
                    system_id = system.id
                    break
        summary["system_id"] = system_id
    rule_payload = lookup_detection_for_rule_id(summary.get("rule_id") or "")
    if rule_payload is not None:
        summary["rule"] = rule_payload
    return Response({"finding": summary})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def org_detection_signals_list(request, organization_id):
    """Opt-in org/host-scoped Signal list for analysts (not in default Findings)."""
    if denied := check_org_access(request, organization_id, "org_detection_signals_list"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    case_name = get_case_name_for_es(org)
    try:
        query, sort = _build_signals_es_query(
            case_name=case_name,
            organization_id=int(organization_id),
            request=request,
        )
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    page, page_size = _paginate(request)
    from_offset = (page - 1) * page_size
    es = elasticsearch_client_from_settings()
    ensure_signals_index_and_alias(es)

    try:
        resp = es.search(
            index=SIGNALS_INDEX_ALIAS,
            body={"from": from_offset, "size": page_size, "query": query, "sort": sort},
            timeout="30s",
        )
    except Exception as exc:
        logger.exception("Signals search failed: %s", exc)
        return Response({"error": "Search failed"}, status=status.HTTP_503_SERVICE_UNAVAILABLE)

    hits = resp.get("hits", {}).get("hits") or []
    total_obj = resp.get("hits", {}).get("total")
    if isinstance(total_obj, dict):
        total = total_obj.get("value", 0)
    else:
        total = int(total_obj or 0)

    signals = []
    for hit in hits:
        source = hit.get("_source") or {}
        if str(source.get("case_name") or "") != case_name:
            continue
        sid = str(source.get("signal_id") or hit.get("_id") or "")
        signals.append(signal_to_api_summary(source, sid))

    return Response(
        {
            "page": page,
            "page_size": page_size,
            "total": total,
            "signals": signals,
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def org_detection_runs_list(request, organization_id):
    if denied := check_org_access(request, organization_id, "org_detection_runs_list"):
        return denied
    runs = DetectionRun.objects.filter(organization_id=organization_id).order_by("-created_at")[
        :100
    ]
    return Response({"runs": DetectionRunSerializer(runs, many=True).data})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def org_detection_run_detail(request, organization_id, run_id):
    if denied := check_org_access(request, organization_id, "org_detection_run_detail"):
        return denied
    try:
        run = DetectionRun.objects.get(id=run_id, organization_id=organization_id)
    except DetectionRun.DoesNotExist:
        return Response({"error": "Run not found"}, status=status.HTTP_404_NOT_FOUND)
    return Response({"run": DetectionRunSerializer(run).data})
