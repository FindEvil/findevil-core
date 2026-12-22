"""DRF views for Velociraptor organization integrations (ticket B / #483)."""

from __future__ import annotations

import logging
from typing import Any

from django.db import DatabaseError
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .edr_connectors.velociraptor import (
    VelociraptorClient,
    VelociraptorError,
    VelociraptorErrorKind,
    normalize_org_id,
    parse_api_client_yaml,
)
from .edr_connectors.velociraptor.address_policy import AddressPolicyError
from .edr_connectors.velociraptor.audit import record_velociraptor_audit
from .edr_connectors.velociraptor.capabilities import (
    apply_permanent_failure,
    build_capabilities_payload,
    clear_failure_state,
    probe_live_capabilities,
    refresh_and_store_capabilities,
)
from .edr_connectors.velociraptor.config import (
    MAX_YAML_BYTES,
    YAML_TOO_LARGE_MESSAGE,
)
from .edr_connectors.velociraptor.connection_string import (
    prefill_host_port_from_connection_string,
)
from .edr_connectors.velociraptor.limits import (
    LimitValidationError,
    default_limits,
    limits_from_gib,
)
from .integration_crypto import (
    apply_encrypted_secret_last_error,
    decrypt_secret,
    encrypt_secret,
)
from .models import (
    DELETE_KEEPS_EVIDENCE_MESSAGE,
    Organization,
    OrganizationVelociraptorIntegration,
    System,
    VelociraptorIntegrationAudit,
)
from .serializers import (
    OrganizationVelociraptorIntegrationReadSerializer,
    OrganizationVelociraptorIntegrationWriteSerializer,
    OrganizationVelociraptorLimitsWriteSerializer,
)
from .tenant_permissions import (
    check_org_access,
    check_staff_access,
    check_staff_to_mutate_org_integration,
)
from .velociraptor_throttle import (
    VelociraptorPermissionRecheckThrottle,
    VelociraptorSaveThrottle,
    VelociraptorTestThrottle,
)

logger = logging.getLogger(__name__)

_YAML_MAX_BYTES = MAX_YAML_BYTES
_DEFAULT_API_PORT = 8001
_MISSING_DIAL_HOST = (
    "Could not read a server address from the API client file. "
    "Check that api_connection_string has a host and port."
)


def _get_org(organization_id: int) -> tuple[Organization | None, Response | None]:
    try:
        return Organization.objects.get(id=organization_id), None
    except Organization.DoesNotExist:
        return None, Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)


def _status_payload(integration: OrganizationVelociraptorIntegration) -> dict[str, Any]:
    data = OrganizationVelociraptorIntegrationReadSerializer(integration).data
    data["configured"] = True
    data["yaml_saved"] = True
    data["delete_keeps_evidence"] = True
    data["delete_confirmation_message"] = DELETE_KEEPS_EVIDENCE_MESSAGE
    data["limits"] = {
        "max_file_gib": integration.max_file_bytes // (1024**3),
        "max_collection_gib": integration.max_collection_bytes // (1024**3),
        "max_file_bytes": integration.max_file_bytes,
        "max_collection_bytes": integration.max_collection_bytes,
    }
    apply_encrypted_secret_last_error(data, integration.api_client_yaml_encrypted)
    return data


def _build_client(
    *,
    config,
    host: str,
    port: int,
    org_id: str,
) -> VelociraptorClient:
    return VelociraptorClient(
        config,
        host=host,
        port=int(port),
        org_id=org_id or "",
    )


def _connection_write_payload(request) -> tuple[dict[str, Any] | None, str | None]:
    """Build serializer input from JSON, form fields, or an uploaded YAML file.

    The file is read in memory and never written to disk. Errors never include
    file contents. Size is measured in UTF-8 bytes for both the multipart file
    path and the text field path (shared message with the browser).
    """
    data = request.data
    if hasattr(data, "dict"):
        payload = data.dict()
    elif isinstance(data, dict):
        payload = dict(data)
    else:
        payload = {}

    uploaded = None
    files = getattr(request, "FILES", None)
    if files is not None:
        uploaded = files.get("api_client_yaml") or files.get("file")
    if uploaded is not None:
        raw = uploaded.read(_YAML_MAX_BYTES + 1)
        if len(raw) > _YAML_MAX_BYTES:
            return None, YAML_TOO_LARGE_MESSAGE
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None, "The API client file must be UTF-8 text."
        payload["api_client_yaml"] = text
        return payload, None

    yaml_text = payload.get("api_client_yaml")
    if isinstance(yaml_text, str) and yaml_text:
        if len(yaml_text.encode("utf-8")) > _YAML_MAX_BYTES:
            return None, YAML_TOO_LARGE_MESSAGE
    return payload, None


def _validated_write(request, *, partial: bool) -> tuple[dict[str, Any] | None, Response | None]:
    payload, payload_err = _connection_write_payload(request)
    if payload_err:
        return None, Response({"error": payload_err}, status=status.HTTP_400_BAD_REQUEST)
    write_ser = OrganizationVelociraptorIntegrationWriteSerializer(data=payload, partial=partial)
    write_ser.is_valid(raise_exception=True)
    return write_ser.validated_data, None


def _resolve_yaml_and_endpoint(
    case: Organization,
    v: dict,
    *,
    allow_blank_yaml_keep: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
    """
    Parse the API client YAML, then choose the dial target.

    Blank form address and port use ``api_connection_string`` from the file.
    A missing port defaults to 8001. Form values override the file when sent.
    Returns a dict with config, yaml_plain, host, port, org_id, api_client_name
    or None, error_message. Does not enforce create-once (callers do).
    """
    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()

    form_host = (v.get("server_address") or "").strip()
    port_raw = v.get("api_port", None)
    org_raw = v.get("velociraptor_org_id", None)

    if "api_client_yaml" in v:
        yaml_in_body = v.get("api_client_yaml")
    else:
        yaml_in_body = None

    if org_raw is None and integration:
        org_id = integration.velociraptor_org_id or ""
    else:
        try:
            org_id = normalize_org_id("" if org_raw is None else org_raw)
        except VelociraptorError as exc:
            return None, exc.plain_message

    if yaml_in_body is None or str(yaml_in_body).strip() == "":
        if not integration or not allow_blank_yaml_keep:
            return None, "api_client_yaml is required."
        try:
            yaml_plain = decrypt_secret(integration.api_client_yaml_encrypted)
        except ValueError as exc:
            return None, str(exc)
    else:
        yaml_plain = str(yaml_in_body)

    try:
        config = parse_api_client_yaml(yaml_plain)
    except VelociraptorError as exc:
        return None, exc.plain_message

    yaml_host, yaml_port = prefill_host_port_from_connection_string(config.api_connection_string)

    host = form_host or yaml_host or ""
    if not host and integration:
        host = (integration.server_address or "").strip()
    if not host:
        return None, _MISSING_DIAL_HOST

    if port_raw is not None and str(port_raw).strip() != "":
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            return None, "api_port must be an integer between 1 and 65535."
    elif yaml_port is not None:
        port = yaml_port
    elif integration and not form_host:
        port = int(integration.api_port or _DEFAULT_API_PORT)
    else:
        port = _DEFAULT_API_PORT
    if not (1 <= port <= 65535):
        return None, "api_port must be an integer between 1 and 65535."

    return {
        "config": config,
        "yaml_plain": yaml_plain,
        "host": host,
        "port": port,
        "org_id": org_id,
        "api_client_name": config.name,
        "prefill_host": yaml_host,
        "prefill_port": yaml_port,
        "integration": integration,
    }, None


def _live_probe(
    *,
    config,
    host: str,
    port: int,
    org_id: str,
    api_client_name: str = "",
) -> tuple[bool, str, dict[str, Any]]:
    """Read-only live probe. Never calls write functions."""
    try:
        client = _build_client(
            config=config,
            host=host,
            port=port,
            org_id=org_id,
        )
        result = probe_live_capabilities(
            client,
            config=config,
            api_client_name=api_client_name or getattr(config, "name", "") or "",
        )
    except AddressPolicyError as exc:
        return False, str(exc), {"error_kind": VelociraptorErrorKind.ADDRESS_REFUSED.value}
    except VelociraptorError as exc:
        return False, exc.plain_message, {"error_kind": exc.kind.value}

    if not result.get("ok"):
        return False, result.get("error") or "Could not connect.", result
    return True, "connected", result


def _encrypt_yaml(yaml_plain: str, organization_id: int) -> tuple[str | None, Response | None]:
    try:
        return encrypt_secret(yaml_plain), None
    except ValueError as exc:
        logger.exception(
            "Velociraptor YAML encryption failed for organization_id=%s", organization_id
        )
        return None, Response(
            {
                "error": str(exc)
                or "Could not encrypt credentials for storage. Check server configuration "
                "(INTEGRATION_CREDENTIALS_KEY)."
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["GET", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_integration(request, organization_id):
    """
    GET: status (never returns YAML).
    DELETE: hard-delete integration row; evidence is kept (staff when configured).
    """
    if denied := check_org_access(
        request, organization_id, "organization_velociraptor_integration"
    ):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    try:
        configured = OrganizationVelociraptorIntegration.objects.filter(organization=case).exists()
        if denied := check_staff_to_mutate_org_integration(
            request,
            "organization_velociraptor_integration",
            configured=configured,
        ):
            return denied

        if request.method == "GET":
            integration = OrganizationVelociraptorIntegration.objects.filter(
                organization=case
            ).first()
            if not integration:
                return Response(
                    {
                        "configured": False,
                        "delete_keeps_evidence": True,
                        "delete_confirmation_message": DELETE_KEEPS_EVIDENCE_MESSAGE,
                        "limits": default_limits().to_api_dict(),
                    }
                )
            return Response(_status_payload(integration))

        integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
        if not integration:
            return Response(status=status.HTTP_204_NO_CONTENT)
        record_velociraptor_audit(
            organization_id=case.id,
            actor=request.user,
            action=VelociraptorIntegrationAudit.ACTION_DELETE,
            details={
                "server_address": integration.server_address,
                "api_port": integration.api_port,
                "api_client_name": integration.api_client_name,
            },
        )
        # Hard-delete config/credentials/caps only. Evidence models must not
        # CASCADE to this row (AC 14).
        OrganizationVelociraptorIntegration.objects.filter(organization=case).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    except DatabaseError:
        logger.exception(
            "Velociraptor integration database error for organization_id=%s",
            organization_id,
        )
        return Response(
            {
                "error": (
                    "Database error while accessing Velociraptor integration storage. "
                    "On the API server run: python manage.py migrate"
                ),
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@throttle_classes([VelociraptorSaveThrottle])
def organization_velociraptor_save(request, organization_id):
    """First connect only (AC 9, 11). Rate limited."""
    if denied := check_org_access(request, organization_id, "organization_velociraptor_save"):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err
    return _save_first_connection(request, case)


def _queue_agent_sync(organization_id: int) -> bool:
    """Queue first/manual agent sync (AC 19). Returns False if Celery is unavailable."""
    from django.conf import settings

    try:
        from .tasks import sync_velociraptor_agents_for_org

        sync_velociraptor_agents_for_org.delay(organization_id)
        logger.info("Queued Velociraptor agent sync for org %s", organization_id)
        return True
    except Exception as exc:
        logger.warning(
            "Could not queue Velociraptor agent sync for org %s: %s",
            organization_id,
            exc,
        )
        if not settings.DEBUG:
            return False
        try:
            from .tasks import sync_velociraptor_agents_for_org

            sync_velociraptor_agents_for_org(organization_id)
            logger.info(
                "DEBUG: synchronous Velociraptor agent sync finished for org %s",
                organization_id,
            )
            return True
        except Exception:
            logger.exception(
                "Inline Velociraptor agent sync failed for organization_id=%s",
                organization_id,
            )
            return False


def _queue_first_connect_sync_and_alert_import(organization_id: int) -> tuple[bool, bool]:
    """
    Queue first agent sync then alerts import (AC 19 + 25).

    Alerts must run after Systems exist so client alerts link reliably; scheduled
    and manual imports still backfill links when agents appear later.
    """
    from django.conf import settings

    try:
        from celery import chain

        from .tasks import import_velociraptor_alerts_for_org, sync_velociraptor_agents_for_org

        chain(
            sync_velociraptor_agents_for_org.s(organization_id),
            import_velociraptor_alerts_for_org.si(organization_id),
        ).apply_async()
        logger.info(
            "Queued Velociraptor agent sync then alert import for org %s",
            organization_id,
        )
        return True, True
    except Exception as exc:
        logger.warning(
            "Could not queue Velociraptor first connect sync chain for org %s: %s",
            organization_id,
            exc,
        )
        if not settings.DEBUG:
            return False, False
        try:
            from .tasks import import_velociraptor_alerts_for_org, sync_velociraptor_agents_for_org

            sync_velociraptor_agents_for_org(organization_id)
            import_velociraptor_alerts_for_org(organization_id)
            logger.info(
                "DEBUG: synchronous Velociraptor agent sync then alert import for org %s",
                organization_id,
            )
            return True, True
        except Exception:
            logger.exception(
                "Inline Velociraptor first connect sync failed for organization_id=%s",
                organization_id,
            )
            return False, False


def _queue_alert_import(organization_id: int) -> bool:
    """Queue first/manual alerts import (AC 25). Returns False if Celery is unavailable."""
    from django.conf import settings

    try:
        from .tasks import import_velociraptor_alerts_for_org

        import_velociraptor_alerts_for_org.delay(organization_id)
        logger.info("Queued Velociraptor alert import for org %s", organization_id)
        return True
    except Exception as exc:
        logger.warning(
            "Could not queue Velociraptor alert import for org %s: %s",
            organization_id,
            exc,
        )
        if not settings.DEBUG:
            return False
        try:
            from .tasks import import_velociraptor_alerts_for_org

            import_velociraptor_alerts_for_org(organization_id)
            logger.info(
                "DEBUG: synchronous Velociraptor alert import finished for org %s",
                organization_id,
            )
            return True
        except Exception:
            logger.exception(
                "Inline Velociraptor alert import failed for organization_id=%s",
                organization_id,
            )
            return False


def _save_first_connection(request, case: Organization) -> Response:
    if OrganizationVelociraptorIntegration.objects.filter(organization=case).exists():
        return Response(
            {
                "error": (
                    "This organization already has a Velociraptor connection. "
                    "Ask Find Evil staff to replace or delete it."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    v, payload_err = _validated_write(request, partial=False)
    if payload_err:
        return payload_err

    resolved, cred_err = _resolve_yaml_and_endpoint(case, v, allow_blank_yaml_keep=False)
    if cred_err:
        return Response({"error": cred_err}, status=status.HTTP_400_BAD_REQUEST)

    live_ok, live_detail, probe = _live_probe(
        config=resolved["config"],
        host=resolved["host"],
        port=resolved["port"],
        org_id=resolved["org_id"],
    )
    if not live_ok:
        return Response(
            {"error": live_detail, "error_kind": probe.get("error_kind", "")},
            status=status.HTTP_400_BAD_REQUEST,
        )

    enc, enc_err = _encrypt_yaml(resolved["yaml_plain"], case.id)
    if enc_err:
        return enc_err

    limits = default_limits()
    now = timezone.now()
    integration = OrganizationVelociraptorIntegration.objects.create(
        organization=case,
        server_address=resolved["host"],
        api_port=resolved["port"],
        velociraptor_org_id=resolved["org_id"],
        api_client_name=resolved["api_client_name"],
        api_client_yaml_encrypted=enc,
        client_cert_not_after=resolved["config"].client_cert_not_after,
        max_file_bytes=limits.max_file_bytes,
        max_collection_bytes=limits.max_collection_bytes,
        connected_at=now,
        last_error="",
        retries_paused=False,
    )

    record_velociraptor_audit(
        organization_id=case.id,
        actor=request.user,
        action=VelociraptorIntegrationAudit.ACTION_CONNECT,
        details={
            "server_address": integration.server_address,
            "api_port": integration.api_port,
            "api_client_name": integration.api_client_name,
        },
    )

    try:
        refresh_and_store_capabilities(integration)
    except Exception:
        logger.exception(
            "Velociraptor capability probe failed after save for organization_id=%s",
            case.id,
        )

    # AC 19 / AC 25: first connect runs agent sync before alerts import.
    agent_sync_queued, alert_import_queued = _queue_first_connect_sync_and_alert_import(case.id)

    data = _status_payload(integration)
    data["verification"] = {
        "ok": True,
        "detail": live_detail,
        "server_version": probe.get("server_version", ""),
        "features": probe.get("features", []),
    }
    data["agent_sync_queued"] = agent_sync_queued
    data["alert_import_queued"] = alert_import_queued
    return Response(data, status=status.HTTP_200_OK)


@api_view(["PUT", "PATCH"])
@permission_classes([IsAuthenticated])
@throttle_classes([VelociraptorSaveThrottle])
def organization_velociraptor_replace(request, organization_id):
    """Replace connection (staff only). Blank YAML keeps the existing file (AC 9, 11)."""
    if denied := check_org_access(request, organization_id, "organization_velociraptor_replace"):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    if not OrganizationVelociraptorIntegration.objects.filter(organization=case).exists():
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )
    if denied := check_staff_access(request, "organization_velociraptor_replace"):
        return denied

    partial = request.method == "PATCH"
    v, payload_err = _validated_write(request, partial=partial)
    if payload_err:
        return payload_err

    resolved, cred_err = _resolve_yaml_and_endpoint(case, v, allow_blank_yaml_keep=True)
    if cred_err:
        return Response({"error": cred_err}, status=status.HTTP_400_BAD_REQUEST)

    live_ok, live_detail, probe = _live_probe(
        config=resolved["config"],
        host=resolved["host"],
        port=resolved["port"],
        org_id=resolved["org_id"],
    )
    if not live_ok:
        return Response(
            {"error": live_detail, "error_kind": probe.get("error_kind", "")},
            status=status.HTTP_400_BAD_REQUEST,
        )

    enc, enc_err = _encrypt_yaml(resolved["yaml_plain"], case.id)
    if enc_err:
        return enc_err

    integration = resolved["integration"]
    assert integration is not None
    integration.server_address = resolved["host"]
    integration.api_port = resolved["port"]
    integration.velociraptor_org_id = resolved["org_id"]
    integration.api_client_name = resolved["api_client_name"]
    integration.api_client_yaml_encrypted = enc
    integration.client_cert_not_after = resolved["config"].client_cert_not_after
    integration.connected_at = timezone.now()
    integration.last_error = ""
    integration.retries_paused = False
    integration.save()

    record_velociraptor_audit(
        organization_id=case.id,
        actor=request.user,
        action=VelociraptorIntegrationAudit.ACTION_REPLACE,
        details={
            "server_address": integration.server_address,
            "api_port": integration.api_port,
            "api_client_name": integration.api_client_name,
        },
    )

    try:
        refresh_and_store_capabilities(integration)
    except Exception:
        logger.exception(
            "Velociraptor capability probe failed after replace for organization_id=%s",
            case.id,
        )

    data = _status_payload(integration)
    data["verification"] = {
        "ok": True,
        "detail": live_detail,
        "server_version": probe.get("server_version", ""),
        "features": probe.get("features", []),
    }
    return Response(data, status=status.HTTP_200_OK)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@throttle_classes([VelociraptorTestThrottle])
def organization_velociraptor_test(request, organization_id):
    """Live test without persisting. Reports version and capability snapshot (AC 12)."""
    if denied := check_org_access(request, organization_id, "organization_velociraptor_test"):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    v, payload_err = _validated_write(request, partial=True)
    if payload_err:
        return payload_err

    allow_keep = OrganizationVelociraptorIntegration.objects.filter(organization=case).exists()
    resolved, cred_err = _resolve_yaml_and_endpoint(case, v, allow_blank_yaml_keep=allow_keep)
    if cred_err:
        return Response({"error": cred_err}, status=status.HTTP_400_BAD_REQUEST)

    live_ok, live_detail, probe = _live_probe(
        config=resolved["config"],
        host=resolved["host"],
        port=resolved["port"],
        org_id=resolved["org_id"],
    )
    body = {
        "ok": live_ok,
        "detail": live_detail,
        "server_version": probe.get("server_version", ""),
        "server_name": probe.get("server_name", ""),
        "features": probe.get("features", []),
        "capabilities": probe.get("capabilities", []),
        "limitations": probe.get("limitations", []),
        "error_kind": probe.get("error_kind", ""),
        "client_cert_expires_soon": probe.get("client_cert_expires_soon", False),
        "client_cert_not_after": probe.get("client_cert_not_after"),
        "prefill_host": resolved.get("prefill_host"),
        "prefill_port": resolved.get("prefill_port"),
        "dialed_host": resolved["host"],
        "dialed_port": resolved["port"],
        "persisted": False,
    }
    if not live_ok:
        return Response(body, status=status.HTTP_400_BAD_REQUEST)
    return Response(body, status=status.HTTP_200_OK)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_verify(request, organization_id):
    """Re-check saved credentials and refresh capabilities (AC 9, 14)."""
    if denied := check_org_access(request, organization_id, "organization_velociraptor_verify"):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )

    try:
        yaml_plain = decrypt_secret(integration.api_client_yaml_encrypted)
        config = parse_api_client_yaml(yaml_plain)
    except (ValueError, VelociraptorError) as exc:
        message = str(exc)
        kind = (
            exc.kind if isinstance(exc, VelociraptorError) else VelociraptorErrorKind.INVALID_CONFIG
        )
        if isinstance(exc, VelociraptorError):
            apply_permanent_failure(integration, exc)
        else:
            integration.last_error = message
            integration.save(update_fields=["last_error", "updated_at"])
        return Response(
            {"ok": False, "error": message, "error_kind": getattr(kind, "value", "")},
            status=status.HTTP_400_BAD_REQUEST,
        )

    live_ok, live_detail, probe = _live_probe(
        config=config,
        host=integration.server_address,
        port=integration.api_port,
        org_id=integration.velociraptor_org_id or "",
    )
    if not live_ok:
        kind_s = probe.get("error_kind") or ""
        try:
            kind = VelociraptorErrorKind(kind_s) if kind_s else VelociraptorErrorKind.CANNOT_REACH
        except ValueError:
            kind = VelociraptorErrorKind.UNKNOWN_RESPONSE
        apply_permanent_failure(integration, VelociraptorError(kind, live_detail))
        return Response(
            {
                "ok": False,
                "error": live_detail,
                "error_kind": kind.value,
                "retries_paused": integration.retries_paused,
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    clear_failure_state(integration)
    try:
        caps = refresh_and_store_capabilities(integration)
    except Exception:
        logger.exception(
            "Velociraptor capability refresh failed on verify for organization_id=%s",
            organization_id,
        )
        caps = probe

    return Response(
        {
            "ok": True,
            "detail": live_detail,
            "server_version": caps.get("server_version", probe.get("server_version", "")),
            "features": caps.get("features", probe.get("features", [])),
            "capabilities": caps.get("capabilities", []),
            "retries_paused": False,
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_capabilities(request, organization_id):
    """Cached capability snapshot; ``?refresh=1`` forces a live probe."""
    if denied := check_org_access(
        request, organization_id, "organization_velociraptor_capabilities"
    ):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )

    refresh = str(request.query_params.get("refresh", "")).lower() in {"1", "true", "yes"}
    payload = build_capabilities_payload(integration, probe_live=refresh)
    if refresh:
        snapshot = {
            key: payload.get(key)
            for key in (
                "ok",
                "server_version",
                "server_name",
                "features",
                "capabilities",
                "limitations",
                "probe_error",
                "error_kind",
                "client_cert_expires_soon",
                "client_cert_not_after",
                "start_collections",
            )
            if key in payload
        }
        integration.capabilities_snapshot = snapshot
        integration.capabilities_probed_at = timezone.now()
        integration.save(update_fields=["capabilities_snapshot", "capabilities_probed_at"])
    return Response(payload)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@throttle_classes([VelociraptorPermissionRecheckThrottle])
def organization_velociraptor_permissions_recheck(request, organization_id):
    """Live permission probe (start_collections); any org member, 1/min, audited."""
    if denied := check_org_access(
        request, organization_id, "organization_velociraptor_permissions_recheck"
    ):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )

    payload = refresh_and_store_capabilities(integration)
    start_value = payload.get("start_collections", "unknown")

    from processor.edr_collection.audit import record_collection_audit_event

    record_collection_audit_event(
        organization=case,
        event_type="capability_recheck",
        provider="velociraptor",
        actor_user=request.user if getattr(request.user, "is_authenticated", False) else None,
        details={
            "start_collections": start_value,
            "api_client_name": integration.api_client_name or "",
        },
    )

    return Response(
        {
            "ok": bool(payload.get("ok")),
            "start_collections": start_value,
            "features": payload.get("features", []),
            "capabilities": payload.get("capabilities", []),
            "limitations": payload.get("limitations", []),
            "probed_at": payload.get("probed_at"),
            "error_kind": payload.get("error_kind") or "",
            "error": payload.get("probe_error") or payload.get("error") or "",
        }
    )


@api_view(["GET", "PATCH"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_limits(request, organization_id):
    """Read or update per-org size caps (AC 31a). PATCH is staff-only."""
    if denied := check_org_access(request, organization_id, "organization_velociraptor_limits"):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        if request.method == "GET":
            return Response(
                {
                    "configured": False,
                    **default_limits().to_api_dict(),
                }
            )
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )

    if request.method == "GET":
        return Response(
            {
                "configured": True,
                "max_file_gib": integration.max_file_bytes // (1024**3),
                "max_collection_gib": integration.max_collection_bytes // (1024**3),
                "max_file_bytes": integration.max_file_bytes,
                "max_collection_bytes": integration.max_collection_bytes,
            }
        )

    if denied := check_staff_access(request, "organization_velociraptor_limits"):
        return denied

    write_ser = OrganizationVelociraptorLimitsWriteSerializer(data=request.data)
    write_ser.is_valid(raise_exception=True)
    v = write_ser.validated_data
    try:
        new_limits = limits_from_gib(
            max_file_gib=v["max_file_gib"],
            max_collection_gib=v["max_collection_gib"],
        )
    except LimitValidationError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    old = {
        "max_file_gib": integration.max_file_bytes // (1024**3),
        "max_collection_gib": integration.max_collection_bytes // (1024**3),
        "max_file_bytes": integration.max_file_bytes,
        "max_collection_bytes": integration.max_collection_bytes,
    }
    integration.max_file_bytes = new_limits.max_file_bytes
    integration.max_collection_bytes = new_limits.max_collection_bytes
    integration.save(update_fields=["max_file_bytes", "max_collection_bytes", "updated_at"])

    record_velociraptor_audit(
        organization_id=case.id,
        actor=request.user,
        action=VelociraptorIntegrationAudit.ACTION_LIMIT_CHANGE,
        details={"old": old, "new": new_limits.to_api_dict()},
    )

    return Response({"configured": True, **new_limits.to_api_dict()})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_agents(request, organization_id):
    """Agents table payload from synced Systems (AC 23, 24)."""
    if denied := check_org_access(request, organization_id, "organization_velociraptor_agents"):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )

    from .velociraptor_sync import list_velociraptor_agents

    return Response(list_velociraptor_agents(case, integration))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_sync_agents(request, organization_id):
    """Queue a manual agent sync (AC 19, 22, 23)."""
    if denied := check_org_access(
        request, organization_id, "organization_velociraptor_sync_agents"
    ):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )
    if integration.retries_paused:
        return Response(
            {
                "error": ("Velociraptor sync is paused until credentials are fixed or verified."),
                "retries_paused": True,
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    record_velociraptor_audit(
        organization_id=case.id,
        actor=request.user,
        action=VelociraptorIntegrationAudit.ACTION_MANUAL_SYNC,
        details={"kind": "agents"},
    )

    queued = _queue_agent_sync(case.id)
    return Response(
        {
            "ok": True,
            "agent_sync_queued": queued,
            "last_sync_at": (
                integration.last_sync_at.isoformat() if integration.last_sync_at else None
            ),
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_alerts(request, organization_id):
    """Alerts table payload (AC 27, 24). Alerts remain listed without a live connection."""
    if denied := check_org_access(request, organization_id, "organization_velociraptor_alerts"):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    system_id = None
    raw_system = request.query_params.get("system_id")
    if raw_system not in (None, ""):
        try:
            system_id = int(raw_system)
        except ValueError:
            return Response(
                {"error": "system_id must be an integer."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not System.objects.filter(id=system_id, organization=case).exists():
            return Response(
                {"error": "System not found in this organization."},
                status=status.HTTP_404_NOT_FOUND,
            )

    from .velociraptor_alerts import list_velociraptor_alerts

    return Response(list_velociraptor_alerts(case, integration, system_id=system_id))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_import_alerts(request, organization_id):
    """Queue a manual alerts import (AC 25, 13)."""
    if denied := check_org_access(
        request, organization_id, "organization_velociraptor_import_alerts"
    ):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )
    if integration.retries_paused:
        return Response(
            {
                "error": (
                    "Velociraptor alert import is paused until credentials are fixed or verified."
                ),
                "retries_paused": True,
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    record_velociraptor_audit(
        organization_id=case.id,
        actor=request.user,
        action=VelociraptorIntegrationAudit.ACTION_ALERT_IMPORT,
        details={"manual": True},
    )

    queued = _queue_alert_import(case.id)
    return Response(
        {
            "ok": True,
            "alert_import_queued": queued,
            "last_alerts_sync_at": (
                integration.last_alerts_sync_at.isoformat()
                if integration.last_alerts_sync_at
                else None
            ),
        }
    )


def _system_in_org(case: Organization, system_id: int) -> tuple[System | None, Response | None]:
    system = System.objects.filter(id=system_id, organization=case).first()
    if not system:
        return None, Response(
            {"error": "System not found in this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )
    return system, None


def _queue_collection_import(job_id: int) -> bool:
    """Queue collection import. Celery args are ids only — never YAML (AC 10)."""
    from processor.edr_connectors.velociraptor.collection_finish import (
        queue_velociraptor_collection_import,
    )

    return queue_velociraptor_collection_import(job_id)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_collections(request, organization_id, system_id):
    """List finished collections with uploads for one System (AC 28, 24)."""
    if denied := check_org_access(
        request, organization_id, "organization_velociraptor_collections"
    ):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err
    system, sys_err = _system_in_org(case, int(system_id))
    if sys_err:
        return sys_err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )
    if integration.retries_paused:
        return Response(
            {
                "error": (
                    "Velociraptor collection listing is paused until credentials are fixed or verified."
                ),
                "retries_paused": True,
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    from .edr_connectors.velociraptor.collections import (
        CollectionListError,
        list_system_collections,
    )
    from .edr_connectors.velociraptor.import_job import client_for_integration

    try:
        vr = client_for_integration(integration)
        payload = list_system_collections(
            case=case,
            system=system,
            integration=integration,
            client=vr,
        )
    except CollectionListError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except AddressPolicyError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except VelociraptorError as exc:
        apply_permanent_failure(integration, exc)
        return Response({"error": exc.plain_message}, status=status.HTTP_400_BAD_REQUEST)
    return Response(payload)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_velociraptor_import_collection(request, organization_id, system_id, flow_id):
    """Queue import of one collection's raw files (AC 29, 13). Deliberate click, never scheduled."""
    if denied := check_org_access(
        request, organization_id, "organization_velociraptor_import_collection"
    ):
        return denied
    case, err = _get_org(organization_id)
    if err:
        return err
    system, sys_err = _system_in_org(case, int(system_id))
    if sys_err:
        return sys_err

    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "No Velociraptor connection is configured for this organization."},
            status=status.HTTP_404_NOT_FOUND,
        )
    if integration.retries_paused:
        return Response(
            {
                "error": (
                    "Velociraptor collection import is paused until credentials are fixed or verified."
                ),
                "retries_paused": True,
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    flow_id = (flow_id or "").strip()
    if not flow_id or len(flow_id) > 128:
        return Response({"error": "flow_id is invalid."}, status=status.HTTP_400_BAD_REQUEST)

    from .edr_connectors.velociraptor.collections import CollectionListError
    from .edr_connectors.velociraptor.import_job import (
        client_for_integration,
        create_import_job,
    )

    try:
        vr = client_for_integration(integration)
        job = create_import_job(
            case=case,
            system=system,
            integration=integration,
            flow_id=flow_id,
            initiated_by=request.user,
            client=vr,
        )
    except LimitValidationError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except CollectionListError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except AddressPolicyError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except VelociraptorError as exc:
        apply_permanent_failure(integration, exc)
        return Response({"error": exc.plain_message}, status=status.HTTP_400_BAD_REQUEST)

    record_velociraptor_audit(
        organization_id=case.id,
        actor=request.user,
        action=VelociraptorIntegrationAudit.ACTION_COLLECTION_IMPORT,
        client_id=job.provenance_client_id,
        flow_id=job.provenance_flow_id,
        details={"system_id": system.id, "job_id": job.id},
    )

    queued = _queue_collection_import(job.id)
    job.celery_task_id = job.celery_task_id or ""
    job.save(update_fields=["celery_task_id"])
    return Response(
        {
            "ok": True,
            "import_queued": queued,
            "acquisition_job_id": job.id,
            "status": job.status,
            "storage_kind": (job.summary or {}).get("storage_kind"),
            "storage_notice": (job.summary or {}).get("storage_notice"),
            "flow_id": job.provenance_flow_id,
            "client_id": job.provenance_client_id,
        },
        status=status.HTTP_202_ACCEPTED,
    )
