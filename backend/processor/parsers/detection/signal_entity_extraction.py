"""Extract correlation entities from OCSF-shaped artifact hits for Signal storage."""

from __future__ import annotations

import re
from typing import Any

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

_HASH_KEYS = ("md5", "sha1", "sha256", "sha512", "value")


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return text


def _first_non_empty(*values: Any) -> str:
    for value in values:
        text = _as_str(value)
        if text:
            return text
    return ""


def _user_account_from_source(source: dict[str, Any]) -> str:
    actor = source.get("actor") if isinstance(source.get("actor"), dict) else {}
    actor_user = actor.get("user") if isinstance(actor.get("user"), dict) else {}
    user = source.get("user") if isinstance(source.get("user"), dict) else {}

    domain = _first_non_empty(actor_user.get("domain"), user.get("domain"))
    name = _first_non_empty(
        actor_user.get("name"),
        user.get("name"),
        source.get("SubjectUserName"),
        source.get("TargetUserName"),
    )
    if domain and name:
        return f"{domain}\\{name}"
    uid = _first_non_empty(actor_user.get("uid"), user.get("uid"), source.get("SubjectUserSid"))
    if uid:
        return uid
    return name


def _process_fields(source: dict[str, Any]) -> tuple[str, str]:
    process = source.get("process") if isinstance(source.get("process"), dict) else {}
    if not process:
        actor = source.get("actor") if isinstance(source.get("actor"), dict) else {}
        proc = actor.get("process") if isinstance(actor.get("process"), dict) else {}
        if proc:
            process = proc
    proc_file = process.get("file") if isinstance(process.get("file"), dict) else {}
    name = _first_non_empty(process.get("name"), process.get("cmd_line"))
    path = _first_non_empty(proc_file.get("path"), process.get("path"))
    return name, path


def _file_path_from_source(source: dict[str, Any]) -> str:
    file_obj = source.get("file") if isinstance(source.get("file"), dict) else {}
    path = _first_non_empty(file_obj.get("path"), file_obj.get("name"))
    if path:
        return path
    process = source.get("process") if isinstance(source.get("process"), dict) else {}
    proc_file = process.get("file") if isinstance(process.get("file"), dict) else {}
    return _first_non_empty(proc_file.get("path"))


def _hash_from_source(source: dict[str, Any]) -> str:
    for container_key in ("file", "process"):
        container = source.get(container_key)
        if not isinstance(container, dict):
            continue
        file_obj = container if container_key == "file" else container.get("file")
        if not isinstance(file_obj, dict):
            continue
        hashes = file_obj.get("hashes")
        if isinstance(hashes, dict):
            for key in _HASH_KEYS:
                val = _as_str(hashes.get(key))
                if val:
                    return val
        elif isinstance(hashes, list):
            for item in hashes:
                if not isinstance(item, dict):
                    continue
                val = _first_non_empty(item.get("value"), *[item.get(k) for k in _HASH_KEYS])
                if val:
                    return val
    unmapped = source.get("unmapped") if isinstance(source.get("unmapped"), dict) else {}
    return _first_non_empty(unmapped.get("prefetch_hash"), unmapped.get("hash"), unmapped.get("sha256"))


def _ip_from_source(source: dict[str, Any]) -> str:
    for endpoint_key in ("src_endpoint", "dst_endpoint"):
        endpoint = source.get(endpoint_key)
        if isinstance(endpoint, dict):
            ip = _as_str(endpoint.get("ip"))
            if ip:
                return ip
    for key in ("source_ip", "dest_ip", "remote_ip", "local_ip"):
        ip = _as_str(source.get(key))
        if ip:
            return ip
    unmapped = source.get("unmapped") if isinstance(source.get("unmapped"), dict) else {}
    for key in ("ip", "src_ip", "dst_ip", "remote_ip"):
        ip = _as_str(unmapped.get(key))
        if ip:
            return ip
    blob = _as_str(source.get("search_blob") or source.get("message"))
    if blob:
        match = _IPV4_RE.search(blob)
        if match:
            return match.group(0)
    return ""


def extract_signal_entities(source: dict[str, Any]) -> dict[str, str]:
    """Return a flat map of extracted entity fields (empty values omitted)."""
    process_name, process_path = _process_fields(source)
    entities = {
        "user_account": _user_account_from_source(source),
        "process_name": process_name,
        "process_path": process_path,
        "file_path": _file_path_from_source(source),
        "ip_address": _ip_from_source(source),
        "file_hash": _hash_from_source(source),
    }
    return {key: value for key, value in entities.items() if value}