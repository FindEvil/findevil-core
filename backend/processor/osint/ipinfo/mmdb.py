"""Local IPinfo Lite MMDB reader (zero egress during lookups)."""

from __future__ import annotations

import hashlib
import logging
import threading
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from django.conf import settings

logger = logging.getLogger(__name__)

IPINFO_ATTRIBUTION = "IP address data powered by IPinfo"
IPINFO_ATTRIBUTION_URL = "https://ipinfo.io"
IPINFO_LICENSE = "CC BY-SA 4.0"

_LOCK = threading.Lock()
_READER: Any | None = None
_READER_PATH: str | None = None


def resolve_mmdb_path() -> Path | None:
    raw = (getattr(settings, "OSINT_IPINFO_LITE_MMDB_PATH", None) or "").strip()
    if raw:
        p = Path(raw)
        if p.is_file():
            return p
    default = Path(settings.BASE_DIR) / "data" / "osint" / "ipinfo_lite.mmdb"
    if default.is_file():
        return default
    return None


def mmdb_is_available() -> bool:
    return resolve_mmdb_path() is not None


def _open_reader() -> Any | None:
    global _READER, _READER_PATH
    path = resolve_mmdb_path()
    if not path:
        _READER = None
        _READER_PATH = None
        return None
    path_s = str(path.resolve())
    with _LOCK:
        if _READER is not None and _READER_PATH == path_s:
            return _READER
        try:
            import maxminddb
        except ImportError as exc:
            logger.warning("maxminddb not installed: %s", exc)
            return None
        try:
            reader = maxminddb.open_database(path_s)
        except Exception as exc:
            logger.warning("IPinfo Lite MMDB open failed: %s", type(exc).__name__)
            return None
        _READER = reader
        _READER_PATH = path_s
        return _READER


def reset_mmdb_reader_cache() -> None:
    """Close cached reader (after upload/refresh)."""
    global _READER, _READER_PATH
    with _LOCK:
        if _READER is not None:
            try:
                _READER.close()
            except Exception:
                pass
        _READER = None
        _READER_PATH = None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _dataset_date_from_build_epoch(epoch: int | None) -> date | None:
    if not epoch:
        return None
    try:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).date()
    except (OverflowError, OSError, ValueError):
        return None


@lru_cache(maxsize=1)
def _installed_row_metadata() -> dict[str, Any]:
    try:
        from processor.models import OsintIpinfoLiteMmdb

        row = OsintIpinfoLiteMmdb.objects.filter(pk=1).first()
        if not row:
            return {}
        return {
            "source": row.source or "",
            "sha256_hex": row.sha256_hex or "",
            "dataset_date": row.dataset_date.isoformat() if row.dataset_date else None,
            "installed_at": row.installed_at.isoformat() if row.installed_at else None,
        }
    except Exception:
        return {}


def mmdb_metadata_payload() -> dict[str, Any]:
    path = resolve_mmdb_path()
    available = path is not None
    build_epoch: int | None = None
    db_type = ""
    if available and path:
        reader = _open_reader()
        if reader is not None:
            try:
                meta = reader.metadata()
                build_epoch = getattr(meta, "build_epoch", None)
                db_type = getattr(meta, "database_type", "") or ""
            except Exception:
                pass
    installed = _installed_row_metadata()
    dataset_date = installed.get("dataset_date")
    if not dataset_date and build_epoch:
        d = _dataset_date_from_build_epoch(build_epoch)
        dataset_date = d.isoformat() if d else None
    sha256_hex = installed.get("sha256_hex") or ""
    if available and path and not sha256_hex:
        try:
            sha256_hex = _sha256_file(path)
        except OSError:
            sha256_hex = ""
    return {
        "available": available,
        "path": str(path) if path else "",
        "database_type": db_type,
        "build_epoch": build_epoch,
        "dataset_date": dataset_date,
        "sha256_hex": sha256_hex,
        "source": installed.get("source") or ("bundled" if available else ""),
        "installed_at": installed.get("installed_at"),
        "attribution": {
            "text": IPINFO_ATTRIBUTION,
            "url": IPINFO_ATTRIBUTION_URL,
            "license": IPINFO_LICENSE,
        },
    }


def lookup_lite_mmdb(ip: str) -> dict[str, Any] | None:
    """Return IPinfo Lite-shaped dict or None if MMDB missing / IP not found."""
    reader = _open_reader()
    if reader is None:
        return None
    try:
        record = reader.get(ip)
    except Exception:
        return None
    if not record or not isinstance(record, dict):
        return None
    return _normalize_lite_record(record)


def _normalize_lite_record(record: dict[str, Any]) -> dict[str, Any]:
    """Normalize IPinfo Lite MMDB / API fields to a common shape."""
    out: dict[str, Any] = {}
    for key in (
        "country",
        "country_code",
        "continent",
        "continent_code",
        "asn",
        "as_name",
        "as_domain",
    ):
        val = record.get(key)
        if val is not None and str(val).strip():
            out[key] = str(val).strip()
    return out


def install_mmdb_bytes(
    data: bytes,
    *,
    source: str,
    sha256_hex: str = "",
    dataset_date: date | None = None,
) -> Path:
    """Write MMDB to configured path atomically and record metadata."""
    dest = resolve_mmdb_path()
    if dest is None:
        configured = getattr(settings, "OSINT_IPINFO_LITE_MMDB_PATH", "") or ""
        if configured.strip():
            dest = Path(configured.strip())
        else:
            dest = Path(settings.BASE_DIR) / "data" / "osint" / "ipinfo_lite.mmdb"
    dest.parent.mkdir(parents=True, exist_ok=True)
    digest = sha256_hex.strip().lower() or hashlib.sha256(data).hexdigest()
    if sha256_hex and digest != sha256_hex.strip().lower():
        raise ValueError("MMDB SHA-256 does not match expected value.")
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(dest)
    reset_mmdb_reader_cache()
    _installed_row_metadata.cache_clear()
    try:
        from django.utils import timezone

        from processor.models import OsintIpinfoLiteMmdb

        OsintIpinfoLiteMmdb.objects.update_or_create(
            pk=1,
            defaults={
                "file_path": str(dest),
                "sha256_hex": digest,
                "dataset_date": dataset_date,
                "source": source[:32],
                "installed_at": timezone.now(),
            },
        )
    except Exception:
        logger.exception("Could not persist IPinfo MMDB metadata row")
    return dest
