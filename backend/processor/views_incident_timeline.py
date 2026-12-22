"""Org-scoped Incident Timeline Phase 2 API: manual milestones and saved attack-graph state."""

from __future__ import annotations

from datetime import datetime
from datetime import timezone as dt_tz
from typing import Any

from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.models import IncidentGraphState, IncidentTimelineMilestone, Organization
from processor.tenant_permissions import check_org_access

VALID_TACTICS = frozenset(
    {
        "initial_access",
        "execution",
        "persistence",
        "discovery",
        "lateral_movement",
        "defense_evasion",
        "exfiltration",
        "activity",
    }
)


def _parse_iso_datetime(raw: Any) -> datetime | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    dt = parse_datetime(s)
    if dt is None:
        return None
    if timezone.is_naive(dt):
        return timezone.make_aware(dt, dt_tz.utc)
    return dt.astimezone(dt_tz.utc)


def _serialize_milestone(row: IncidentTimelineMilestone) -> dict[str, Any]:
    created_by = row.created_by
    return {
        "id": row.id,
        "timestamp": row.timestamp.astimezone(dt_tz.utc).isoformat().replace("+00:00", "Z"),
        "title": row.title,
        "description": row.description,
        "tactic": row.tactic,
        "source_label": row.source_label,
        "host_name": row.host_name,
        "target_host": row.target_host,
        "created_by": (
            {
                "username": created_by.username,
                "first_name": created_by.first_name or "",
                "last_name": created_by.last_name or "",
            }
            if created_by is not None
            else None
        ),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def _serialize_graph_state(state: IncidentGraphState | None) -> dict[str, Any]:
    if state is None:
        return {
            "node_positions": {},
            "node_annotations": {},
            "custom_edges": [],
            "collection_checklist": [],
            "updated_at": None,
        }
    return {
        "node_positions": dict(state.node_positions or {}),
        "node_annotations": dict(state.node_annotations or {}),
        "custom_edges": list(state.custom_edges or []),
        "collection_checklist": list(state.collection_checklist or []),
        "updated_at": state.updated_at.isoformat() if state.updated_at else None,
    }


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def incident_timeline_milestones(request, organization_id):
    """List or create manual analyst milestones on the org's Incident Timeline."""
    if denied := check_org_access(request, organization_id, "incident_timeline_milestones"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        rows = IncidentTimelineMilestone.objects.filter(organization=org).select_related(
            "created_by"
        )
        return Response({"milestones": [_serialize_milestone(r) for r in rows]})

    title = str(request.data.get("title") or "").strip()[:240]
    if not title:
        return Response({"error": "title is required"}, status=status.HTTP_400_BAD_REQUEST)

    ts = _parse_iso_datetime(request.data.get("timestamp"))
    if ts is None:
        return Response(
            {"error": "timestamp must be a valid ISO-8601 datetime"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    tactic = str(request.data.get("tactic") or "activity").strip().lower()
    if tactic not in VALID_TACTICS:
        tactic = "activity"

    row = IncidentTimelineMilestone.objects.create(
        organization=org,
        timestamp=ts,
        title=title,
        description=str(request.data.get("description") or "").strip(),
        tactic=tactic,
        source_label=str(request.data.get("source_label") or "Analyst Milestone").strip()[:120]
        or "Analyst Milestone",
        host_name=str(request.data.get("host_name") or "").strip()[:255],
        target_host=str(request.data.get("target_host") or "").strip()[:255],
        created_by=request.user,
    )
    return Response(_serialize_milestone(row), status=status.HTTP_201_CREATED)


@api_view(["PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def incident_timeline_milestone_detail(request, organization_id, milestone_id):
    """Update or delete a manual milestone scoped to the organization."""
    if denied := check_org_access(request, organization_id, "incident_timeline_milestone_detail"):
        return denied
    try:
        row = IncidentTimelineMilestone.objects.select_related("created_by").get(
            id=milestone_id, organization_id=organization_id
        )
    except IncidentTimelineMilestone.DoesNotExist:
        return Response({"error": "Milestone not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "DELETE":
        row.delete()
        return Response({"deleted": True, "id": int(milestone_id)})

    updated_fields: list[str] = ["updated_at"]
    if "title" in request.data:
        title = str(request.data.get("title") or "").strip()[:240]
        if not title:
            return Response({"error": "title cannot be empty"}, status=status.HTTP_400_BAD_REQUEST)
        row.title = title
        updated_fields.append("title")

    if "timestamp" in request.data:
        ts = _parse_iso_datetime(request.data.get("timestamp"))
        if ts is None:
            return Response(
                {"error": "timestamp must be a valid ISO-8601 datetime"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        row.timestamp = ts
        updated_fields.append("timestamp")

    if "description" in request.data:
        row.description = str(request.data.get("description") or "").strip()
        updated_fields.append("description")

    if "tactic" in request.data:
        tactic = str(request.data.get("tactic") or "activity").strip().lower()
        row.tactic = tactic if tactic in VALID_TACTICS else "activity"
        updated_fields.append("tactic")

    if "source_label" in request.data:
        row.source_label = (
            str(request.data.get("source_label") or "Analyst Milestone").strip()[:120]
            or "Analyst Milestone"
        )
        updated_fields.append("source_label")

    if "host_name" in request.data:
        row.host_name = str(request.data.get("host_name") or "").strip()[:255]
        updated_fields.append("host_name")

    if "target_host" in request.data:
        row.target_host = str(request.data.get("target_host") or "").strip()[:255]
        updated_fields.append("target_host")

    row.save(update_fields=updated_fields)
    return Response(_serialize_milestone(row))


@api_view(["GET", "PATCH"])
@permission_classes([IsAuthenticated])
def incident_timeline_graph_state(request, organization_id):
    """Read or update saved Attack Graph layout, annotations, custom edges, and checklist."""
    if denied := check_org_access(request, organization_id, "incident_timeline_graph_state"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        state = IncidentGraphState.objects.filter(organization=org).first()
        return Response(_serialize_graph_state(state))

    state, _ = IncidentGraphState.objects.get_or_create(organization=org)
    updated_fields: list[str] = ["updated_by", "updated_at"]

    if "node_positions" in request.data:
        val = request.data.get("node_positions")
        if not isinstance(val, dict):
            return Response(
                {"error": "node_positions must be an object"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        state.node_positions = val
        updated_fields.append("node_positions")

    if "node_annotations" in request.data:
        val = request.data.get("node_annotations")
        if not isinstance(val, dict):
            return Response(
                {"error": "node_annotations must be an object"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        state.node_annotations = val
        updated_fields.append("node_annotations")

    if "custom_edges" in request.data:
        val = request.data.get("custom_edges")
        if not isinstance(val, list):
            return Response(
                {"error": "custom_edges must be an array"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        state.custom_edges = val
        updated_fields.append("custom_edges")

    if "collection_checklist" in request.data:
        val = request.data.get("collection_checklist")
        if not isinstance(val, list):
            return Response(
                {"error": "collection_checklist must be an array"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        state.collection_checklist = val
        updated_fields.append("collection_checklist")

    state.updated_by = request.user
    state.save(update_fields=updated_fields)
    return Response(_serialize_graph_state(state))
