"""Single-use password setup links (#668)."""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.utils import timezone

from .models import PasswordSetupToken

User = get_user_model()
TOKEN_TTL = timedelta(hours=24)


def _digest(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def create_password_setup_token(
    *, user: User, created_by: User | None
) -> tuple[str, PasswordSetupToken]:
    raw = secrets.token_urlsafe(32)
    expires = timezone.now() + TOKEN_TTL
    row = PasswordSetupToken.objects.create(
        user=user,
        token_digest=_digest(raw),
        expires_at=expires,
        created_by=created_by,
    )
    return raw, row


def consume_password_setup_token(raw_token: str) -> User | None:
    row = (
        PasswordSetupToken.objects.select_related("user")
        .filter(token_digest=_digest(raw_token), used_at__isnull=True)
        .first()
    )
    if row is None or row.expires_at < timezone.now():
        return None
    row.used_at = timezone.now()
    row.save(update_fields=["used_at"])
    return row.user
