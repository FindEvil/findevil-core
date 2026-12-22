"""Encrypt and decrypt integration credentials at rest.

Production (DEBUG=False) requires a dedicated Fernet key via
``INTEGRATION_CREDENTIALS_KEY`` (legacy alias ``FALCON_CREDENTIALS_KEY``).
The ``SECRET_KEY``-derived fallback is never used on the production runtime
encrypt/decrypt path. It is only used when DEBUG is True (local encrypt/decrypt
without a dedicated key) and inside the ``reencrypt_integration_secrets``
management command.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import warnings
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings

logger = logging.getLogger(__name__)

MISSING_KEY_MESSAGE = (
    "INTEGRATION_CREDENTIALS_KEY is not set. Generate a Fernet key "
    '(python -c "from cryptography.fernet import Fernet; '
    'print(Fernet.generate_key().decode())") and set it in the environment '
    "before saving integration secrets."
)

REENCRYPT_NEEDED_MESSAGE = "re-encrypt needed or re-enter the token"

_LEGACY_KEY_WARNING = (
    "FALCON_CREDENTIALS_KEY is deprecated; set INTEGRATION_CREDENTIALS_KEY instead."
)


class MissingIntegrationCredentialsKey(ValueError):
    """Raised when production encrypt/decrypt needs a dedicated key that is unset."""

    def __init__(self, message: str = MISSING_KEY_MESSAGE):
        super().__init__(message)


class ReencryptNeeded(ValueError):
    """Dedicated key cannot open ciphertext; re-encrypt or re-enter the secret."""

    def __init__(self, message: str = REENCRYPT_NEEDED_MESSAGE):
        super().__init__(message)


def _legacy_falcon_key() -> str:
    return (os.environ.get("FALCON_CREDENTIALS_KEY") or "").strip()


def _raw_dedicated_key() -> tuple[str | None, bool]:
    """Return (key_material, used_legacy_alias).

    Prefers ``settings.INTEGRATION_CREDENTIALS_KEY`` so tests can use
    ``override_settings``. Falls back to env vars when settings is empty.
    """
    env_primary = (os.environ.get("INTEGRATION_CREDENTIALS_KEY") or "").strip()
    env_legacy = _legacy_falcon_key()
    from_settings = (getattr(settings, "INTEGRATION_CREDENTIALS_KEY", None) or "").strip()

    if from_settings:
        used_legacy = bool(env_legacy) and not env_primary and from_settings == env_legacy
        return from_settings, used_legacy
    if env_primary:
        return env_primary, False
    if env_legacy:
        return env_legacy, True
    return None, False


def has_dedicated_credentials_key() -> bool:
    raw, _ = _raw_dedicated_key()
    return bool(raw)


def _fernet_from_raw(raw: str) -> Fernet:
    try:
        return Fernet(raw.strip().encode("ascii"))
    except Exception as e:
        logger.error("Invalid INTEGRATION_CREDENTIALS_KEY: %s", e)
        raise ValueError(
            "INTEGRATION_CREDENTIALS_KEY must be a Fernet key from "
            "cryptography.fernet.Fernet.generate_key().decode()"
        ) from e


def fallback_fernet() -> Fernet:
    """Fernet derived from Django ``SECRET_KEY``.

    Allowed only when DEBUG is True (local encrypt/decrypt with no dedicated
    key) and inside the ``reencrypt_integration_secrets`` management command.
    Production runtime encrypt/decrypt must never call this when a dedicated
    key is set — unreadable ciphertext raises ``ReencryptNeeded`` instead.
    """
    digest = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def dedicated_fernet() -> Fernet | None:
    """Return Fernet for the dedicated key, or None if unset."""
    raw, used_legacy = _raw_dedicated_key()
    if not raw:
        return None
    if used_legacy:
        warnings.warn(_LEGACY_KEY_WARNING, DeprecationWarning, stacklevel=2)
    return _fernet_from_raw(raw)


def _runtime_fernet(*, allow_fallback: bool) -> Fernet:
    """
    Resolve the Fernet used for normal encrypt/decrypt.

    When ``allow_fallback`` is False (production), a missing dedicated key raises
    ``MissingIntegrationCredentialsKey`` — the SECRET_KEY fallback is never used.
    """
    dedicated = dedicated_fernet()
    if dedicated is not None:
        return dedicated
    if allow_fallback:
        return fallback_fernet()
    raise MissingIntegrationCredentialsKey()


def _fernet() -> Fernet:
    """Fernet for encrypt/decrypt at runtime (no SECRET_KEY fallback when DEBUG=False)."""
    return _runtime_fernet(allow_fallback=bool(settings.DEBUG))


def encrypt_secret(plain: str) -> str:
    if not plain:
        raise ValueError("Secret must be non-empty")
    return _fernet().encrypt(plain.encode("utf-8")).decode("ascii")


def decrypt_secret(token: str) -> str:
    if not token:
        raise ValueError("Encrypted secret is empty")
    fernet = _fernet()
    try:
        return fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken as e:
        # Dedicated key is active but ciphertext is not under it (legacy fallback,
        # corrupt, or wrong key). Do not probe SECRET_KEY fallback at runtime —
        # that is command/DEBUG-only. Surface the same migrate/re-enter message.
        if has_dedicated_credentials_key():
            raise ReencryptNeeded() from e
        raise ValueError("Could not decrypt stored secret") from e


def try_decrypt_secret(token: str) -> tuple[str | None, str | None]:
    """
    Decrypt once for status/masking helpers.

    Returns ``(plaintext, None)`` on success, or ``(None, user-facing message)``
    on failure. Empty token returns ``(None, None)``. Never logs the token.
    """
    if not token:
        return None, None
    try:
        return decrypt_secret(token), None
    except ValueError as exc:
        return None, str(exc)


def encrypted_secret_status(token: str) -> str | None:
    """
    Return a user-facing status when stored ciphertext cannot be used as-is.

    Does not return plaintext. Used by integration GET/status payloads.
    """
    _, err = try_decrypt_secret(token)
    return err


def apply_encrypted_secret_last_error(data: dict[str, Any], token: str) -> None:
    """If stored ciphertext is unusable, set ``data['last_error']`` from status."""
    cred_status = encrypted_secret_status(token)
    if cred_status:
        data["last_error"] = cred_status


def mask_client_id(client_id: str) -> str:
    cid = (client_id or "").strip()
    if len(cid) <= 8:
        return "****"
    return f"{cid[:4]}…{cid[-4:]}"
