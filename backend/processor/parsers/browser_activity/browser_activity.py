"""Parse browser database Artifacts into Browser activity OCSF records."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sqlite3
import struct
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

OCSF_VERSION = "1.7.0"
HTTP_CLASS_UID = 4002
HTTP_ACTIVITY_GET = 4
HTTP_TYPE_UID = HTTP_CLASS_UID * 100 + HTTP_ACTIVITY_GET
HTTP_CATEGORY_UID = 4
FS_CLASS_UID = 1001
FS_ACTIVITY_CREATE = 1
FS_TYPE_UID = FS_CLASS_UID * 100 + FS_ACTIVITY_CREATE
FS_CATEGORY_UID = 1
SEVERITY_INFO = 1

WEBKIT_EPOCH_US = 11_644_473_600_000_000
MAC_EPOCH_S = 978_307_200
FILETIME_EPOCH_MS = 11_644_473_600_000

CHROMIUM_VISIT_TYPES = {
    0: "link",
    1: "typed",
    2: "auto_bookmark",
    3: "auto_subframe",
    4: "manual_subframe",
    5: "generated",
    6: "auto_toplevel",
    7: "form_submit",
    8: "reload",
    9: "keyword",
    10: "keyword_generated",
}

FIREFOX_VISIT_TYPES = {
    1: "link",
    2: "typed",
    3: "bookmark",
    4: "embed",
    5: "redirect_permanent",
    6: "redirect_temporary",
    7: "download",
    8: "framed_link",
    9: "reload",
}

CHROMIUM_DOWNLOAD_STATES = {
    0: "in_progress",
    1: "complete",
    2: "cancelled",
    3: "interrupted",
}

PRODUCT_MARKERS = (
    ("/google/chrome/", "chrome"),
    ("/microsoft/edge/", "edge"),
    ("/bravesoftware/brave-browser/", "brave"),
    ("/chromium/", "chromium"),
    ("/vivaldi/", "vivaldi"),
    ("/opera software/opera gx", "opera"),
    ("/opera software/opera", "opera"),
    ("/mozilla/firefox/", "firefox"),
    ("/safari/", "safari"),
    ("/windows/webcache/", "ie"),
)


def records_from_path(path: str | Path) -> list[dict[str, Any]]:
    """Emit Browser activity OCSF records from a browser database Artifact."""
    db_path = Path(path)
    if not db_path.is_file():
        return []
    basename = db_path.name.lower()
    try:
        if basename.startswith("webcachev") and basename.endswith(".dat"):
            return _parse_webcache(db_path)
        if basename == "logins.json":
            return _parse_firefox_logins_json(db_path)
        if basename.endswith(".jsonlz4"):
            return _parse_firefox_sessionstore(db_path)
        if basename == "cookies.binarycookies":
            return _parse_safari_binarycookies(db_path)
        header = db_path.read_bytes()[:4]
        if header == b"SNSS":
            return _parse_chromium_snss(db_path)
        return _parse_sqlite(db_path)
    except Exception:
        logger.exception("Browser activity parse failed for %s", db_path)
        return []


def _parse_sqlite(db_path: Path) -> list[dict[str, Any]]:
    tmp_dir = tempfile.mkdtemp(prefix="browser_activity_")
    try:
        dest = Path(tmp_dir) / db_path.name
        shutil.copy2(db_path, dest)
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = db_path.parent / f"{db_path.name}{suffix}"
            if sidecar.is_file():
                shutil.copy2(sidecar, Path(tmp_dir) / sidecar.name)
        conn = sqlite3.connect(str(dest))
        conn.row_factory = sqlite3.Row
        try:
            tables = _table_names(conn)
            ctx = _path_context(db_path)
            if "urls" in tables and "visits" in tables:
                ctx["browser_engine"] = "chromium"
                if not ctx.get("browser_product"):
                    ctx["browser_product"] = "chrome"
                return _parse_chromium(conn, ctx)
            if "logins" in tables:
                ctx["browser_engine"] = "chromium"
                if not ctx.get("browser_product"):
                    ctx["browser_product"] = "chrome"
                return _parse_chromium_logins(conn, ctx)
            if "cookies" in tables:
                ctx["browser_engine"] = "chromium"
                if not ctx.get("browser_product"):
                    ctx["browser_product"] = "chrome"
                return _parse_chromium_cookies(conn, ctx)
            if "playback" in tables or (
                "origin" in tables and db_path.name.lower() == "media history"
            ):
                ctx["browser_engine"] = "chromium"
                if not ctx.get("browser_product"):
                    ctx["browser_product"] = "chrome"
                return _parse_chromium_media_history(conn, ctx)
            if "moz_places" in tables and "moz_historyvisits" in tables:
                ctx["browser_engine"] = "firefox"
                ctx["browser_product"] = ctx.get("browser_product") or "firefox"
                return _parse_firefox(conn, ctx)
            if "moz_cookies" in tables:
                ctx["browser_engine"] = "firefox"
                ctx["browser_product"] = ctx.get("browser_product") or "firefox"
                return _parse_firefox_cookies(conn, ctx)
            if "history_items" in tables and "history_visits" in tables:
                ctx["browser_engine"] = "safari"
                ctx["browser_product"] = "safari"
                return _parse_safari(conn, ctx)
            return []
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return []
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _table_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()
    return {str(r[0]) for r in rows}


def _parse_chromium(conn: sqlite3.Connection, ctx: dict[str, str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    visit_rows = conn.execute(
        """
        SELECT v.visit_time AS visit_time, v.transition AS transition,
               u.url AS url, u.title AS title
        FROM visits v JOIN urls u ON u.id = v.url
        """
    ).fetchall()
    for row in visit_rows:
        visit_type = CHROMIUM_VISIT_TYPES.get(int(row["transition"] or 0) & 0xFF, "unknown")
        records.append(
            _visit_record(
                ctx,
                url=row["url"] or "",
                title=row["title"] or "",
                time_ms=_webkit_us_to_unix_ms(row["visit_time"]),
                visit_type=visit_type,
            )
        )
    if _has_table(conn, "downloads"):
        for row in conn.execute("SELECT * FROM downloads").fetchall():
            cols = row.keys()
            target = _row_get(row, cols, "target_path") or _row_get(row, cols, "current_path") or ""
            state = CHROMIUM_DOWNLOAD_STATES.get(int(_row_get(row, cols, "state") or -1), "unknown")
            tab_url = _row_get(row, cols, "tab_url") or _row_get(row, cols, "site_url") or ""
            start_time = _row_get(row, cols, "start_time")
            size = _row_get(row, cols, "total_bytes") or _row_get(row, cols, "received_bytes") or 0
            records.append(
                _download_record(
                    ctx,
                    path=str(target),
                    time_ms=_webkit_us_to_unix_ms(start_time),
                    state=state,
                    url=str(tab_url),
                    size=int(size or 0),
                )
            )
    if _has_table(conn, "keyword_search_terms"):
        for row in conn.execute(
            """
            SELECT k.term AS term, u.url AS url, u.last_visit_time AS last_visit_time
            FROM keyword_search_terms k
            LEFT JOIN urls u ON u.id = k.url_id
            """
        ).fetchall():
            records.append(
                _typed_search_record(
                    ctx,
                    query=row["term"] or "",
                    url=row["url"] or "",
                    time_ms=_webkit_us_to_unix_ms(row["last_visit_time"]),
                )
            )
    return records


def _parse_firefox(conn: sqlite3.Connection, ctx: dict[str, str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for row in conn.execute(
        """
        SELECT h.visit_date AS visit_date, h.visit_type AS visit_type,
               p.url AS url, p.title AS title
        FROM moz_historyvisits h JOIN moz_places p ON p.id = h.place_id
        """
    ).fetchall():
        visit_type = FIREFOX_VISIT_TYPES.get(int(row["visit_type"] or 0), "unknown")
        records.append(
            _visit_record(
                ctx,
                url=row["url"] or "",
                title=row["title"] or "",
                time_ms=_firefox_us_to_unix_ms(row["visit_date"]),
                visit_type=visit_type,
            )
        )
    if _has_table(conn, "moz_inputhistory"):
        for row in conn.execute(
            """
            SELECT i.input AS input, p.url AS url, p.last_visit_date AS last_visit_date
            FROM moz_inputhistory i
            LEFT JOIN moz_places p ON p.id = i.place_id
            """
        ).fetchall():
            query = (row["input"] or "").strip()
            if not query or "://" in query:
                continue
            records.append(
                _typed_search_record(
                    ctx,
                    query=query,
                    url=row["url"] or "",
                    time_ms=_firefox_us_to_unix_ms(row["last_visit_date"]),
                )
            )
    if _has_table(conn, "moz_annos") and _has_table(conn, "moz_anno_attributes"):
        for row in conn.execute(
            """
            SELECT a.content AS content, p.url AS url, a.dateAdded AS date_added, attr.name AS name
            FROM moz_annos a
            JOIN moz_anno_attributes attr ON attr.id = a.anno_attribute_id
            LEFT JOIN moz_places p ON p.id = a.place_id
            WHERE lower(attr.name) LIKE '%download%'
            """
        ).fetchall():
            records.append(
                _download_record(
                    ctx,
                    path=str(row["content"] or ""),
                    time_ms=_firefox_us_to_unix_ms(row["date_added"]),
                    state="unknown",
                    url=str(row["url"] or ""),
                    size=0,
                )
            )
    return records


def _parse_safari(conn: sqlite3.Connection, ctx: dict[str, str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for row in conn.execute(
        """
        SELECT v.visit_time AS visit_time, v.title AS title, v.origin AS origin,
               i.url AS url
        FROM history_visits v JOIN history_items i ON i.id = v.history_item
        """
    ).fetchall():
        origin = int(row["origin"] or 0)
        visit_type = {0: "link", 1: "reload"}.get(origin, f"origin_{origin}")
        records.append(
            _visit_record(
                ctx,
                url=row["url"] or "",
                title=row["title"] or "",
                time_ms=_safari_to_unix_ms(row["visit_time"]),
                visit_type=visit_type,
            )
        )
    return records


_PROFILE_BASENAMES = {
    "history",
    "archived history",
    "cookies",
    "login data",
    "media history",
    "current session",
    "last session",
    "current tabs",
    "last tabs",
    "places.sqlite",
    "cookies.sqlite",
    "logins.json",
    "sessionstore.jsonlz4",
    "recovery.jsonlz4",
    "previous.jsonlz4",
    "cookies.binarycookies",
}

_URL_IN_BYTES = re.compile(rb"https?://[^\x00\s\"'<>]+", re.IGNORECASE)


def _parse_chromium_cookies(conn: sqlite3.Connection, ctx: dict[str, str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for row in conn.execute("SELECT * FROM cookies").fetchall():
        cols = row.keys()
        host = str(_row_get(row, cols, "host_key") or "")
        name = str(_row_get(row, cols, "name") or "")
        path = str(_row_get(row, cols, "path") or "/")
        plaintext = _row_get(row, cols, "value")
        encrypted = _row_get(row, cols, "encrypted_value")
        extra: dict[str, Any] = {
            "cookie_name": name,
            "cookie_host": host,
            "cookie_path": path,
            "http_only": bool(_row_get(row, cols, "is_httponly")),
            "secure": bool(_row_get(row, cols, "is_secure")),
        }
        if isinstance(plaintext, str) and plaintext:
            extra["cookie_value"] = plaintext[:2048]
        elif encrypted:
            extra["value_encrypted"] = True
        records.append(
            _http_kind_record(
                ctx,
                kind="cookie",
                url=_cookie_url(host, path),
                time_ms=_webkit_us_to_unix_ms(_row_get(row, cols, "creation_utc")),
                extra=extra,
            )
        )
    return records


def _parse_chromium_logins(conn: sqlite3.Connection, ctx: dict[str, str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for row in conn.execute("SELECT * FROM logins").fetchall():
        cols = row.keys()
        origin = str(_row_get(row, cols, "origin_url") or _row_get(row, cols, "signon_realm") or "")
        username = str(_row_get(row, cols, "username_value") or "")
        extra: dict[str, Any] = {}
        if username:
            extra["username"] = username
        extra["password_present"] = bool(_row_get(row, cols, "password_value"))
        time_ms = _webkit_us_to_unix_ms(
            _row_get(row, cols, "date_last_used") or _row_get(row, cols, "date_created")
        )
        records.append(
            _http_kind_record(ctx, kind="saved_login", url=origin, time_ms=time_ms, extra=extra)
        )
    return records


def _parse_chromium_media_history(conn: sqlite3.Connection, ctx: dict[str, str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not _has_table(conn, "playback"):
        return records
    sql = "SELECT * FROM playback"
    if _has_table(conn, "origin"):
        # origin_id join when present
        origin_cols = {row[1] for row in conn.execute("PRAGMA table_info(origin)").fetchall()}
        playback_cols = {row[1] for row in conn.execute("PRAGMA table_info(playback)").fetchall()}
        if "origin_id" in playback_cols and "origin" in origin_cols:
            sql = """
                SELECT p.*, o.origin AS origin_url
                FROM playback p LEFT JOIN origin o ON o.id = p.origin_id
            """
    for row in conn.execute(sql).fetchall():
        cols = row.keys()
        url = str(
            _row_get(row, cols, "url")
            or _row_get(row, cols, "origin_url")
            or _row_get(row, cols, "origin")
            or ""
        )
        if not url:
            continue
        watch = _row_get(row, cols, "watch_time_s") or _row_get(row, cols, "watch_time")
        extra: dict[str, Any] = {}
        if watch is not None:
            extra["watch_time_s"] = int(watch)
        title = _row_get(row, cols, "title")
        if title:
            extra["title"] = str(title)
        time_raw = (
            _row_get(row, cols, "last_updated_time_s")
            or _row_get(row, cols, "timestamp_ms")
            or _row_get(row, cols, "timestamp_s")
        )
        time_ms = _media_time_to_unix_ms(time_raw)
        records.append(
            _http_kind_record(ctx, kind="media_playback", url=url, time_ms=time_ms, extra=extra)
        )
    return records


def _parse_firefox_cookies(conn: sqlite3.Connection, ctx: dict[str, str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for row in conn.execute("SELECT * FROM moz_cookies").fetchall():
        cols = row.keys()
        host = str(_row_get(row, cols, "host") or "")
        name = str(_row_get(row, cols, "name") or "")
        path = str(_row_get(row, cols, "path") or "/")
        value = _row_get(row, cols, "value")
        extra: dict[str, Any] = {
            "cookie_name": name,
            "cookie_host": host,
            "cookie_path": path,
            "http_only": bool(_row_get(row, cols, "isHttpOnly") or _row_get(row, cols, "ishttponly")),
            "secure": bool(_row_get(row, cols, "isSecure") or _row_get(row, cols, "issecure")),
        }
        if isinstance(value, str) and value:
            extra["cookie_value"] = value[:2048]
        records.append(
            _http_kind_record(
                ctx,
                kind="cookie",
                url=_cookie_url(host, path),
                time_ms=_firefox_us_to_unix_ms(
                    _row_get(row, cols, "creationTime") or _row_get(row, cols, "lastAccessed")
                ),
                extra=extra,
            )
        )
    return records


def _parse_firefox_logins_json(db_path: Path) -> list[dict[str, Any]]:
    ctx = _path_context(db_path)
    ctx["browser_engine"] = "firefox"
    ctx["browser_product"] = ctx.get("browser_product") or "firefox"
    try:
        payload = json.loads(db_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return []
    records: list[dict[str, Any]] = []
    for item in payload.get("logins") or []:
        if not isinstance(item, dict):
            continue
        origin = str(item.get("hostname") or item.get("formSubmitURL") or "")
        extra: dict[str, Any] = {
            "password_present": bool(item.get("encryptedPassword") or item.get("password")),
        }
        time_ms = _int_or_zero(item.get("timeLastUsed") or item.get("timeCreated"))
        records.append(
            _http_kind_record(ctx, kind="saved_login", url=origin, time_ms=time_ms, extra=extra)
        )
    return records


def _parse_firefox_sessionstore(db_path: Path) -> list[dict[str, Any]]:
    ctx = _path_context(db_path)
    ctx["browser_engine"] = "firefox"
    ctx["browser_product"] = ctx.get("browser_product") or "firefox"
    raw = db_path.read_bytes()
    text = _decode_mozlz4_or_json(raw)
    if not text:
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []
    time_ms = _file_mtime_ms(db_path)
    records: list[dict[str, Any]] = []
    for window in payload.get("windows") or []:
        if not isinstance(window, dict):
            continue
        for tab in window.get("tabs") or []:
            if not isinstance(tab, dict):
                continue
            entries = tab.get("entries") or []
            if not entries:
                continue
            idx = int(tab.get("index") or len(entries)) - 1
            idx = max(0, min(idx, len(entries) - 1))
            entry = entries[idx] if isinstance(entries[idx], dict) else {}
            url = str(entry.get("url") or "")
            title = str(entry.get("title") or "")
            extra = {"title": title} if title else {}
            if url:
                records.append(
                    _http_kind_record(
                        ctx, kind="session_tab", url=url, time_ms=time_ms, extra=extra
                    )
                )
    return records


def _parse_chromium_snss(db_path: Path) -> list[dict[str, Any]]:
    ctx = _path_context(db_path)
    ctx["browser_engine"] = "chromium"
    if not ctx.get("browser_product"):
        ctx["browser_product"] = "chrome"
    data = db_path.read_bytes()
    time_ms = _file_mtime_ms(db_path)
    seen: set[str] = set()
    records: list[dict[str, Any]] = []
    for match in _URL_IN_BYTES.finditer(data):
        try:
            url = match.group(0).decode("ascii", "ignore").rstrip(".,);")
        except Exception:
            continue
        if not url or url in seen:
            continue
        seen.add(url)
        records.append(_http_kind_record(ctx, kind="session_tab", url=url, time_ms=time_ms))
    return records


def _parse_safari_binarycookies(db_path: Path) -> list[dict[str, Any]]:
    ctx = _path_context(db_path)
    ctx["browser_engine"] = "safari"
    ctx["browser_product"] = "safari"
    data = db_path.read_bytes()
    if not data.startswith(b"cook"):
        return []
    records: list[dict[str, Any]] = []
    try:
        num_pages = int.from_bytes(data[4:8], "big")
        offsets = [
            int.from_bytes(data[8 + i * 4 : 12 + i * 4], "big") for i in range(num_pages)
        ]
    except Exception:
        return []
    for offset in offsets:
        if offset < 0 or offset + 8 > len(data):
            continue
        page = data[offset:]
        num_cookies = int.from_bytes(page[4:8], "big")
        cookie_offsets = [
            int.from_bytes(page[8 + i * 4 : 12 + i * 4], "little") for i in range(num_cookies)
        ]
        for cookie_off in cookie_offsets:
            rec = _safari_cookie_from_page(page, cookie_off)
            if rec is None:
                continue
            host, name, path, value, time_ms = rec
            extra: dict[str, Any] = {
                "cookie_name": name,
                "cookie_host": host,
                "cookie_path": path,
            }
            if value:
                extra["cookie_value"] = value[:2048]
            records.append(
                _http_kind_record(
                    ctx,
                    kind="cookie",
                    url=_cookie_url(host, path),
                    time_ms=time_ms,
                    extra=extra,
                )
            )
    return records


def _safari_cookie_from_page(
    page: bytes, cookie_off: int
) -> tuple[str, str, str, str, int] | None:
    if cookie_off + 56 > len(page):
        return None
    blob = page[cookie_off:]
    size = int.from_bytes(blob[0:4], "little")
    if size < 56 or cookie_off + size > len(page):
        return None
    cookie = blob[:size]
    url_off = int.from_bytes(cookie[16:20], "little")
    name_off = int.from_bytes(cookie[20:24], "little")
    path_off = int.from_bytes(cookie[24:28], "little")
    value_off = int.from_bytes(cookie[28:32], "little")
    expiry = struct.unpack_from("<d", cookie, 40)[0]
    host = _cstring(cookie, url_off)
    name = _cstring(cookie, name_off)
    path = _cstring(cookie, path_off)
    value = _cstring(cookie, value_off)
    time_ms = _safari_to_unix_ms(expiry)
    return host, name, path, value, time_ms


def _cstring(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")


def _decode_mozlz4_or_json(raw: bytes) -> str:
    if raw.startswith(b"mozLz4a"):
        try:
            import lz4.block

            return lz4.block.decompress(raw[8:]).decode("utf-8")
        except Exception:
            logger.warning("Unable to decompress mozLz4a sessionstore (install lz4)")
            return ""
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        return ""


def _cookie_url(host: str, path: str) -> str:
    hostname = host.lstrip(".")
    suffix = path if path.startswith("/") else f"/{path}"
    if not hostname:
        return ""
    return f"https://{hostname}{suffix}"


def _media_time_to_unix_ms(value: Any) -> int:
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        return 0
    if number <= 0:
        return 0
    if number >= 10**12:
        return number
    return number * 1000


def _int_or_zero(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _file_mtime_ms(path: Path) -> int:
    try:
        return int(path.stat().st_mtime * 1000)
    except OSError:
        return 0


def _http_kind_record(
    ctx: dict[str, str],
    *,
    kind: str,
    url: str,
    time_ms: int,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rec = _base_record(ctx, time_ms)
    rec.update(
        {
            "class_uid": HTTP_CLASS_UID,
            "activity_id": HTTP_ACTIVITY_GET,
            "type_uid": HTTP_TYPE_UID,
            "category_uid": HTTP_CATEGORY_UID,
            "http_request": {"url": _url_parts(url)},
        }
    )
    rec["unmapped"]["record_kind"] = kind
    if extra:
        rec["unmapped"].update(extra)
    return rec


def _parse_webcache(db_path: Path) -> list[dict[str, Any]]:
    try:
        import pyesedb
    except ImportError:
        logger.warning("pyesedb unavailable; skipping WebCache %s", db_path)
        return []
    ctx = _path_context(db_path)
    ctx["browser_engine"] = "webcache"
    ctx["browser_product"] = ctx.get("browser_product") or "ie"
    records: list[dict[str, Any]] = []
    esedb = pyesedb.file()
    try:
        esedb.open(str(db_path))
    except Exception:
        logger.exception("Unable to open WebCache %s", db_path)
        return []
    try:
        for i in range(esedb.get_number_of_tables()):
            table = esedb.get_table(i)
            name = table.get_name()
            if isinstance(name, bytes):
                name = name.decode("utf-8", "replace")
            name_l = name.lower()
            kind = None
            if "history" in name_l:
                kind = "visit"
            elif "download" in name_l:
                kind = "download"
            elif "search" in name_l:
                kind = "typed_search"
            if kind is None:
                continue
            n_cols = table.get_number_of_columns()
            n_records = table.get_number_of_records()
            if n_records == 0:
                continue
            col_names: list[str] = []
            first = table.get_record(0)
            for c in range(n_cols):
                col = first.get_column_name(c)
                if isinstance(col, bytes):
                    col = col.decode("utf-8", "replace")
                col_names.append(col)
            for r in range(n_records):
                rec = table.get_record(r)
                values = {}
                for c, col in enumerate(col_names):
                    raw = rec.get_value_data(c)
                    values[col.lower()] = _ese_value(raw, rec.get_column_type(c))
                url = _first_str(values, ("url", "filename", "accessurl"))
                time_ms = _first_time_ms(values)
                if kind == "visit" and url:
                    records.append(_visit_record(ctx, url=url, title="", time_ms=time_ms, visit_type="link"))
                elif kind == "download":
                    target = _first_str(values, ("filename", "filepath", "url")) or ""
                    records.append(
                        _download_record(ctx, path=target, time_ms=time_ms, state="unknown", url=url, size=0)
                    )
                elif kind == "typed_search":
                    query = _first_str(values, ("query", "term", "searchterm")) or url
                    if query:
                        records.append(
                            _typed_search_record(ctx, query=query, url=url, time_ms=time_ms)
                        )
    finally:
        try:
            esedb.close()
        except Exception:
            pass
    return records


def _ese_value(raw: Any, col_type: int) -> Any:
    if raw is None:
        return None
    if col_type == 8:  # DATETIME / FILETIME
        return _filetime_to_unix_ms(raw)
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-16-le", "ignore").replace("\x00", "").strip()
            if text:
                return text
        except Exception:
            pass
        try:
            return raw.decode("utf-8", "ignore").strip()
        except Exception:
            return raw
    return raw


def _first_str(values: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = values.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _first_time_ms(values: dict[str, Any]) -> int:
    for key, val in values.items():
        if val is None:
            continue
        if "time" in key or "access" in key:
            if isinstance(val, int) and val > 0:
                return val if val > 10_000_000_000 else val * 1000
    return 0


def _filetime_to_unix_ms(raw: Any) -> int:
    if raw is None:
        return 0
    if isinstance(raw, int):
        filetime = raw
    elif isinstance(raw, bytes):
        if len(raw) < 8:
            return 0
        filetime = int.from_bytes(raw[:8], "little", signed=False)
    else:
        return 0
    if filetime <= 0:
        return 0
    return max(0, filetime // 10_000 - FILETIME_EPOCH_MS)


def _has_table(conn: sqlite3.Connection, name: str) -> bool:
    return name in _table_names(conn)


def _row_get(row: sqlite3.Row, cols: list[str], name: str) -> Any:
    if name in cols:
        return row[name]
    return None


def _path_context(db_path: Path) -> dict[str, str]:
    normalized = str(db_path).replace("\\", "/").lower()
    product = ""
    for marker, name in PRODUCT_MARKERS:
        if marker in normalized:
            product = name
            break
    profile = ""
    parts = Path(str(db_path).replace("\\", "/")).parts
    basename = db_path.name.lower()
    parent = parts[-2].lower() if len(parts) >= 2 else ""
    if len(parts) >= 3 and parent in {"sessions", "sessionstore-backups", "network"}:
        profile = parts[-3]
    elif basename == "cookies.binarycookies":
        profile = ""
    elif basename in _PROFILE_BASENAMES and len(parts) >= 2:
        profile = parts[-2]
    os_user = _os_user_from_parts(parts)
    return {
        "source_path": str(db_path),
        "browser_product": product,
        "browser_profile": profile,
        "os_user": os_user,
    }


def _os_user_from_parts(parts: tuple[str, ...]) -> str:
    lowered = [p.lower() for p in parts]
    for needle in ("users", "home"):
        if needle in lowered:
            idx = lowered.index(needle)
            if idx + 1 < len(parts):
                candidate = parts[idx + 1]
                if candidate not in {".", ".."}:
                    return candidate
    return ""


def _webkit_us_to_unix_ms(value: Any) -> int:
    try:
        webkit_us = int(value or 0)
    except (TypeError, ValueError):
        return 0
    if webkit_us <= 0:
        return 0
    return max(0, (webkit_us - WEBKIT_EPOCH_US) // 1000)


def _firefox_us_to_unix_ms(value: Any) -> int:
    try:
        firefox_us = int(value or 0)
    except (TypeError, ValueError):
        return 0
    if firefox_us <= 0:
        return 0
    return firefox_us // 1000


def _safari_to_unix_ms(value: Any) -> int:
    try:
        cocoa_s = float(value or 0)
    except (TypeError, ValueError):
        return 0
    return int((cocoa_s + MAC_EPOCH_S) * 1000)


def _url_parts(url: str) -> dict[str, str]:
    parsed = urlparse(url or "")
    return {
        "url": url or "",
        "hostname": parsed.hostname or "",
        "path": parsed.path or "",
        "scheme": parsed.scheme or "",
    }


def _base_record(ctx: dict[str, str], time_ms: int) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "severity_id": SEVERITY_INFO,
        "time": int(time_ms or 0),
        "device": {"name": "unknown", "type_id": 0},
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": "FindEvil Browser Activity Parser", "version": "1.0"},
            "profiles": ["host"],
        },
        "unmapped": {
            "browser_engine": ctx.get("browser_engine") or "",
            "source_path": ctx.get("source_path") or "",
        },
    }
    if ctx.get("browser_product"):
        rec["unmapped"]["browser_product"] = ctx["browser_product"]
    if ctx.get("browser_profile"):
        rec["unmapped"]["browser_profile"] = ctx["browser_profile"]
    if ctx.get("os_user"):
        rec["actor"] = {"user": {"name": ctx["os_user"]}}
    return rec


def _visit_record(
    ctx: dict[str, str],
    *,
    url: str,
    title: str,
    time_ms: int,
    visit_type: str,
) -> dict[str, Any]:
    rec = _base_record(ctx, time_ms)
    rec.update(
        {
            "class_uid": HTTP_CLASS_UID,
            "activity_id": HTTP_ACTIVITY_GET,
            "type_uid": HTTP_TYPE_UID,
            "category_uid": HTTP_CATEGORY_UID,
            "http_request": {"url": _url_parts(url)},
        }
    )
    rec["unmapped"]["record_kind"] = "visit"
    rec["unmapped"]["visit_type"] = visit_type
    if title:
        rec["unmapped"]["title"] = title
    return rec


def _typed_search_record(
    ctx: dict[str, str],
    *,
    query: str,
    url: str,
    time_ms: int,
) -> dict[str, Any]:
    rec = _base_record(ctx, time_ms)
    rec.update(
        {
            "class_uid": HTTP_CLASS_UID,
            "activity_id": HTTP_ACTIVITY_GET,
            "type_uid": HTTP_TYPE_UID,
            "category_uid": HTTP_CATEGORY_UID,
            "http_request": {"url": _url_parts(url)},
        }
    )
    rec["unmapped"]["record_kind"] = "typed_search"
    rec["unmapped"]["query"] = query
    return rec


def _download_record(
    ctx: dict[str, str],
    *,
    path: str,
    time_ms: int,
    state: str,
    url: str,
    size: int,
) -> dict[str, Any]:
    rec = _base_record(ctx, time_ms)
    name = os.path.basename(path.replace("\\", "/")) if path else ""
    rec.update(
        {
            "class_uid": FS_CLASS_UID,
            "activity_id": FS_ACTIVITY_CREATE,
            "type_uid": FS_TYPE_UID,
            "category_uid": FS_CATEGORY_UID,
            "file": {"path": path, "name": name, "size": size},
        }
    )
    rec["unmapped"]["record_kind"] = "download"
    rec["unmapped"]["download_state"] = state
    if url:
        rec["unmapped"]["url"] = url
    return rec


def main() -> None:
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description="Parse browser databases to Browser activity OCSF JSONL")
    parser.add_argument(
        "-f",
        "--file",
        required=True,
        help="Browser Artifact (History, Cookies, Login Data, sessionstore, WebCache, …)",
    )
    parser.add_argument("-o", "--output", help="Output JSONL path (default stdout)")
    args = parser.parse_args()
    records = records_from_path(args.file)
    lines = "\n".join(json.dumps(r, ensure_ascii=False) for r in records)
    if args.output:
        Path(args.output).write_text(lines + ("\n" if lines else ""), encoding="utf-8")
    else:
        sys.stdout.write(lines + ("\n" if lines else ""))


if __name__ == "__main__":
    main()
