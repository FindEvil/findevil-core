"""Org-scoped CRUD for custom collection profiles (CP-2)."""

from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.collection_profiles import (
    AUDIT_EVENT_ARCHIVE,
    AUDIT_EVENT_CLONE,
    AUDIT_EVENT_CREATE,
    AUDIT_EVENT_UPDATE,
    CollectionProfileValidationError,
    audit_profile_details,
    collection_profile_to_dict,
    save_collection_profile,
    validate_clone_payload,
    validate_profile_payload,
)
from processor.edr_collection.audit import record_collection_audit_event
from processor.models import CollectionProfile, Organization
from processor.tenant_permissions import check_org_access


def _validation_error_response(exc: CollectionProfileValidationError) -> Response:
    return Response({"code": exc.code, "detail": exc.detail}, status=status.HTTP_400_BAD_REQUEST)


def _get_org(organization_id: int) -> tuple[Organization | None, Response | None]:
    try:
        return Organization.objects.get(id=organization_id), None
    except Organization.DoesNotExist:
        return None, Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)


def _get_profile(
    organization: Organization, profile_id: int
) -> tuple[CollectionProfile | None, Response | None]:
    try:
        return CollectionProfile.objects.get(id=profile_id, organization=organization), None
    except CollectionProfile.DoesNotExist:
        return None, Response(
            {"error": "Collection profile not found"}, status=status.HTTP_404_NOT_FOUND
        )


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def organization_collection_profiles(request, organization_id):
    endpoint = "organization_collection_profiles"
    if denied := check_org_access(request, organization_id, endpoint):
        return denied
    org, err = _get_org(organization_id)
    if err:
        return err
    assert org is not None

    if request.method == "GET":
        os_filter = (request.query_params.get("os") or "").strip().lower()
        include_archived = (request.query_params.get("include_archived") or "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        qs = CollectionProfile.objects.filter(organization=org)
        if not include_archived:
            qs = qs.filter(archived=False)
        if os_filter:
            if os_filter in ("win", "windows"):
                qs = qs.filter(os=CollectionProfile.OS_WINDOWS)
            elif os_filter in ("mac", "macos", "darwin", "osx"):
                qs = qs.filter(os=CollectionProfile.OS_MACOS)
            else:
                qs = qs.filter(os=os_filter)
        profiles = [collection_profile_to_dict(row, include_artifacts=False) for row in qs]
        return Response({"profiles": profiles})

    data = request.data if isinstance(request.data, dict) else {}
    try:
        validated = validate_profile_payload(data, for_create=True)
    except CollectionProfileValidationError as exc:
        return _validation_error_response(exc)

    try:
        profile = save_collection_profile(org, request.user, validated=validated)
    except CollectionProfileValidationError as exc:
        return _validation_error_response(exc)

    record_collection_audit_event(
        organization=org,
        event_type=AUDIT_EVENT_CREATE,
        actor_user=request.user,
        details=audit_profile_details(profile),
    )
    return Response(collection_profile_to_dict(profile), status=status.HTTP_201_CREATED)


@api_view(["GET", "PATCH"])
@permission_classes([IsAuthenticated])
def organization_collection_profile_detail(request, organization_id, profile_id):
    endpoint = "organization_collection_profile_detail"
    if denied := check_org_access(request, organization_id, endpoint):
        return denied
    org, err = _get_org(organization_id)
    if err:
        return err
    assert org is not None
    profile, err = _get_profile(org, int(profile_id))
    if err:
        return err
    assert profile is not None

    if request.method == "GET":
        return Response(collection_profile_to_dict(profile))

    if profile.archived:
        return Response(
            {"code": "archived", "detail": "Archived profiles cannot be edited."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    data = request.data if isinstance(request.data, dict) else {}
    try:
        validated = validate_profile_payload(data, for_create=False, existing=profile)
    except CollectionProfileValidationError as exc:
        return _validation_error_response(exc)

    try:
        profile = save_collection_profile(org, request.user, validated=validated, existing=profile)
    except CollectionProfileValidationError as exc:
        return _validation_error_response(exc)

    record_collection_audit_event(
        organization=org,
        event_type=AUDIT_EVENT_UPDATE,
        actor_user=request.user,
        details=audit_profile_details(profile),
    )
    return Response(collection_profile_to_dict(profile))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_collection_profile_archive(request, organization_id, profile_id):
    endpoint = "organization_collection_profile_archive"
    if denied := check_org_access(request, organization_id, endpoint):
        return denied
    org, err = _get_org(organization_id)
    if err:
        return err
    assert org is not None
    profile, err = _get_profile(org, int(profile_id))
    if err:
        return err
    assert profile is not None

    if profile.archived:
        return Response(collection_profile_to_dict(profile))

    profile.archived = True
    profile.updated_by = request.user
    profile.save(update_fields=["archived", "updated_by", "updated_at"])

    record_collection_audit_event(
        organization=org,
        event_type=AUDIT_EVENT_ARCHIVE,
        actor_user=request.user,
        details=audit_profile_details(profile),
    )
    return Response(collection_profile_to_dict(profile))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_collection_profiles_clone(request, organization_id):
    endpoint = "organization_collection_profiles_clone"
    if denied := check_org_access(request, organization_id, endpoint):
        return denied
    org, err = _get_org(organization_id)
    if err:
        return err
    assert org is not None

    data = request.data if isinstance(request.data, dict) else {}
    try:
        clone_spec = validate_clone_payload(data)
    except CollectionProfileValidationError as exc:
        return _validation_error_response(exc)

    if clone_spec["source"] == "custom":
        source_profile, err = _get_profile(org, clone_spec["custom_id"])
        if err:
            return err
        assert source_profile is not None
        validated = {
            "name": clone_spec["name"],
            "description": source_profile.description,
            "os": source_profile.os,
            "artifact_ids": list(source_profile.artifact_ids or []),
            "custom_paths": list(source_profile.custom_paths or []),
        }
        clone_meta = {"cloned_from": source_profile.public_id}
    else:
        validated = {
            "name": clone_spec["name"],
            "description": clone_spec.get("description", ""),
            "os": clone_spec["os"],
            "artifact_ids": clone_spec["artifact_ids"],
            "custom_paths": clone_spec["custom_paths"],
        }
        clone_meta = {"cloned_from": "builtin", "builtin_profile_id": clone_spec["profile_id"]}

    try:
        validate_profile_payload(validated, for_create=True)
    except CollectionProfileValidationError as exc:
        return _validation_error_response(exc)

    try:
        profile = save_collection_profile(org, request.user, validated=validated)
    except CollectionProfileValidationError as exc:
        return _validation_error_response(exc)

    record_collection_audit_event(
        organization=org,
        event_type=AUDIT_EVENT_CLONE,
        actor_user=request.user,
        details=audit_profile_details(profile, **clone_meta),
    )
    return Response(collection_profile_to_dict(profile), status=status.HTTP_201_CREATED)
