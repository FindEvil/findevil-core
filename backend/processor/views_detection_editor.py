"""HTTP views for the Detection editor (compile / Test / platform-pack write)."""

from __future__ import annotations

import logging

import yaml
from elasticsearch.exceptions import ElasticsearchException
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.models import Detection, DetectionRun, Organization, System
from processor.parsers.detection.esql_pack import enqueue_esql_pack_run
from processor.parsers.detection.import_rules import parse_sigma_title
from processor.parsers.detection.sigma_engine import MAX_RULE_CONTENT_BYTES
from processor.parsers.detection.sigma_esql import (
    PLATFORM_PACK_SOURCE_REPO,
    apply_log_source_to_content,
    compile_sigma_to_esql,
    execute_esql_query,
    format_esql_query_error,
    inject_esql_tenant_scope,
    is_platform_pack_repo,
    list_log_sources,
    records_from_esql_response,
)
from processor.tenant_permissions import check_org_access, check_staff_access
from processor.user_artifacts import get_case_name_for_es, get_system_name_for_es

logger = logging.getLogger(__name__)

_ALL_HOSTS_SENTINELS = frozenset({"", "*", "all", "__all__"})


def _run_payload(run: DetectionRun) -> dict:
    return {
        "id": run.id,
        "status": run.status,
        "rules_total": run.rules_total,
        "rules_completed": run.rules_completed,
        "findings_emitted": run.findings_emitted,
        "error": run.error or "",
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
    }


def _compile_payload(result) -> dict:
    return {
        "valid": result.valid,
        "errors": result.errors,
        "esql": result.esql,
        "index": result.index,
        "logsource": result.logsource,
    }


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_detection_log_sources(request):
    return Response({"log_sources": list_log_sources()})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def compile_detection_sigma(request):
    if "content" not in request.data:
        return Response({"error": "content is required"}, status=400)
    content = request.data.get("content")
    if not isinstance(content, str):
        return Response({"error": "content must be a string"}, status=400)
    log_source = request.data.get("log_source")
    if log_source is not None and not isinstance(log_source, str):
        return Response({"error": "log_source must be a string"}, status=400)
    result = compile_sigma_to_esql(content, log_source)
    return Response(_compile_payload(result))


def _prepare_write_content(request) -> tuple[str | None, Response | None]:
    if "content" not in request.data:
        return None, Response({"error": "content is required"}, status=400)
    content = request.data.get("content")
    if not isinstance(content, str):
        return None, Response({"error": "content must be a string"}, status=400)
    if len(content.encode("utf-8")) > MAX_RULE_CONTENT_BYTES:
        return None, Response({"error": "Rule content exceeds size limit"}, status=400)
    log_source = request.data.get("log_source")
    if log_source is not None and not isinstance(log_source, str):
        return None, Response({"error": "log_source must be a string"}, status=400)
    if log_source:
        rewritten, errors = apply_log_source_to_content(content, log_source)
        if not errors:
            content = rewritten
    return content, None


def _write_fields(request, content: str) -> dict:
    name = request.data.get("name")
    if not isinstance(name, str) or not name.strip():
        name = parse_sigma_title(content, "Untitled Detection")
    description = request.data.get("description")
    if not isinstance(description, str):
        description = ""
    category = None
    try:
        data = yaml.safe_load(content)
        if isinstance(data, dict) and isinstance(data.get("logsource"), dict):
            category = data["logsource"].get("product") or data["logsource"].get("category")
    except Exception:
        category = None
    return {
        "name": name.strip()[:255],
        "description": description,
        "category": str(category)[:100] if category else None,
        "content": content,
        "type": "sigma",
        "is_enabled": True,
        "source_repo": PLATFORM_PACK_SOURCE_REPO,
    }


def create_platform_detection(request):
    if denied := check_staff_access(request, "create_platform_detection"):
        return denied
    content, err = _prepare_write_content(request)
    if err is not None:
        return err
    fields = _write_fields(request, content)
    detection = Detection.objects.create(**fields)
    if not detection.source_path:
        detection.source_path = f"platform/{detection.stable_rule_id()}.yml"
        detection.save(update_fields=["source_path"])
    from processor.views import _detection_detail_payload

    return Response({"detection": _detection_detail_payload(detection)}, status=201)


def update_platform_detection(request, detection_id: int):
    if denied := check_staff_access(request, "update_platform_detection"):
        return denied
    try:
        detection = Detection.objects.get(pk=detection_id)
    except Detection.DoesNotExist:
        return Response({"error": "Not found"}, status=404)
    if not is_platform_pack_repo(detection.source_repo):
        return Response({"error": "Only platform-pack Detections can be updated"}, status=403)
    content, err = _prepare_write_content(request)
    if err is not None:
        return err
    fields = _write_fields(request, content)
    detection.name = fields["name"]
    detection.description = fields["description"]
    detection.category = fields["category"]
    detection.content = fields["content"]
    detection.type = "sigma"
    detection.is_enabled = True
    detection.source_repo = PLATFORM_PACK_SOURCE_REPO
    if not detection.source_path:
        detection.source_path = f"platform/{detection.stable_rule_id()}.yml"
    detection.save()
    from processor.views import _detection_detail_payload

    return Response({"detection": _detection_detail_payload(detection)})


def _resolve_host(organization_id: int, host: str) -> System | None:
    qs = System.objects.filter(organization_id=organization_id)
    return (
        qs.filter(es_system_name=host).first()
        or qs.filter(name=host).first()
        or qs.filter(hostname=host).first()
        or qs.filter(folder_path=host).first()
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def test_detection(request):
    organization_id = request.data.get("organization_id")
    if organization_id is None:
        return Response({"error": "organization_id is required"}, status=400)
    try:
        organization_id = int(organization_id)
    except (TypeError, ValueError):
        return Response({"error": "organization_id must be an integer"}, status=400)
    host_raw = request.data.get("host", "")
    if host_raw is None:
        host_raw = ""
    if not isinstance(host_raw, str):
        return Response({"error": "host must be a string"}, status=400)
    host = host_raw.strip()
    all_hosts = host.lower() in _ALL_HOSTS_SENTINELS

    if denied := check_org_access(request, organization_id, "test_detection"):
        return denied
    try:
        org = Organization.objects.get(pk=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=404)
    system_name = None
    if not all_hosts:
        system = _resolve_host(organization_id, host)
        if system is None:
            return Response({"error": "Unknown Host"}, status=400)
        system_name = get_system_name_for_es(system)

    content = request.data.get("content")
    detection_id = request.data.get("detection_id")
    if not isinstance(content, str) or not content.strip():
        if detection_id is None:
            return Response({"error": "detection_id or content is required"}, status=400)
        try:
            detection = Detection.objects.get(pk=int(detection_id))
        except (Detection.DoesNotExist, TypeError, ValueError):
            return Response({"error": "Not found"}, status=404)
        content = detection.content or ""

    log_source = request.data.get("log_source")
    if log_source is not None and not isinstance(log_source, str):
        return Response({"error": "log_source must be a string"}, status=400)

    size = request.data.get("size", 50)
    try:
        size = int(size)
    except (TypeError, ValueError):
        return Response({"error": "size must be an integer"}, status=400)
    size = min(50, max(1, size))

    result = compile_sigma_to_esql(content, log_source)
    if not result.valid or not result.esql or not result.index:
        return Response(
            {
                "error": "Compile failed",
                "errors": result.errors,
            },
            status=400,
        )

    case_name = get_case_name_for_es(org)
    scoped = inject_esql_tenant_scope(
        result.esql,
        case_name=case_name,
        system_name=system_name,
        size=size,
    )
    try:
        raw = execute_esql_query(scoped)
    except ElasticsearchException as exc:
        message = format_esql_query_error(exc)
        logger.warning("Detection Test ES|QL failed: %s", message)
        return Response({"error": message, "errors": [message]}, status=400)
    records = records_from_esql_response(raw if isinstance(raw, dict) else {}, result.index)
    total = int(raw.get("total") or len(records)) if isinstance(raw, dict) else len(records)
    return Response(
        {
            "records": records,
            "total": total,
            "capped": len(records) >= size or total > len(records),
            "esql": scoped,
            "index": result.index,
        }
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def start_esql_pack_run(request, organization_id, system_id):
    if denied := check_staff_access(request, "esql_pack_run"):
        return denied
    if denied := check_org_access(request, organization_id, "esql_pack_run"):
        return denied
    try:
        System.objects.get(pk=system_id, organization_id=organization_id)
    except System.DoesNotExist:
        return Response({"error": "Host not found"}, status=404)
    run = enqueue_esql_pack_run(
        organization_id=int(organization_id),
        system_id=int(system_id),
    )
    return Response({"run": _run_payload(run)})
