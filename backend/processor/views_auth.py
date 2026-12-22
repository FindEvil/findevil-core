"""Password setup and auth helper endpoints (#668)."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .auth_audit import record_auth_event
from .password_tokens import consume_password_setup_token
from .user_security import get_or_create_security, revoke_user_auth

User = get_user_model()


@api_view(["POST"])
@permission_classes([AllowAny])
def set_password_with_token(request):
    """POST /api/auth/set-password/ — redeem a single-use invite token."""
    token = (request.data.get("token") or "").strip()
    password = request.data.get("password") or ""
    if not token or not password:
        return Response(
            {"code": "validation_error", "detail": "token and password are required."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    user = consume_password_setup_token(token)
    if user is None:
        return Response(
            {"code": "token_invalid", "detail": "Invalid or expired token."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    from django.contrib.auth.password_validation import validate_password
    from django.core.exceptions import ValidationError

    try:
        validate_password(password, user=user)
    except ValidationError as exc:
        return Response(
            {"code": "password_weak", "detail": list(exc.messages)},
            status=status.HTTP_400_BAD_REQUEST,
        )
    user.set_password(password)
    user.is_active = True
    user.save(update_fields=["password", "is_active"])
    sec = get_or_create_security(user)
    sec.must_reset_password = False
    sec.save(update_fields=["must_reset_password"])
    revoke_user_auth(user)
    record_auth_event(
        event_type="password_set_via_token",
        actor_user_id=user.pk,
        target_user_id=user.pk,
    )
    return Response({"ok": True})
