"""Velociraptor organization id validation (AC 6)."""

from __future__ import annotations

import re

from .errors import VelociraptorError, VelociraptorErrorKind

_ORG_ID_RE = re.compile(r"^[A-Za-z0-9._-]{0,64}$")


def normalize_org_id(raw: str | None) -> str:
    """Return the org id to send on the wire.

    Blank or None means the Velociraptor default org (empty string).
    """
    value = "" if raw is None else str(raw).strip()
    if not _ORG_ID_RE.fullmatch(value):
        raise VelociraptorError(VelociraptorErrorKind.INVALID_ORG)
    return value
