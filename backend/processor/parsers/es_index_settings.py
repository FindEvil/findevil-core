"""Single-node Elasticsearch index defaults and explicit post-ingest refresh helpers."""

from __future__ import annotations

import logging
import os
from typing import Any, Sequence

from processor.fe_env import fe_env, fe_small

logger = logging.getLogger(__name__)

# High-volume artifact indices benefit from a 30s refresh interval during ingest,
# paired with explicit refreshes before post-parse readers run.
HIGH_VOLUME_INDICES = frozenset({"mft", "usnjrnl", "evtx", "evtx-v2", "iis"})
_DEFAULT_HIGH_VOLUME_REFRESH_INTERVAL = "30s"


def default_number_of_replicas() -> int:
    """Return default replica count (0 for single-node Pilot / Core / small mode)."""
    if fe_small():
        return 0
    raw = fe_env("FE_ES_NUMBER_OF_REPLICAS") or os.environ.get("ES_INDEX_NUMBER_OF_REPLICAS", "")
    raw_stripped = raw.strip()
    if raw_stripped.isdigit():
        return max(0, int(raw_stripped))
    return 0


def _prod_cluster_index_defaults_enabled() -> bool:
    """True when multi-node prod settings (replicas / shards) should apply on index create."""
    if fe_small():
        return False
    return default_number_of_replicas() >= 1


def default_number_of_shards(index_name: str) -> int | None:
    """Explicit primary shard count for high-volume indices on new multi-node clusters."""
    if not _prod_cluster_index_defaults_enabled():
        return None
    name = (index_name or "").strip().lower()
    env_key = f"FE_ES_SHARDS_{name.upper().replace('-', '_')}"
    raw = (fe_env(env_key) or os.environ.get(env_key, "")).strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    defaults = {"evtx-v2": 6, "mft": 4}
    return defaults.get(name)


def high_volume_refresh_interval() -> str:
    """Return refresh_interval for high-volume ingest indices."""
    raw = fe_env("FE_ES_REFRESH_INTERVAL") or os.environ.get(
        "ES_HIGH_VOLUME_REFRESH_INTERVAL", ""
    )
    cleaned = raw.strip()
    return cleaned or _DEFAULT_HIGH_VOLUME_REFRESH_INTERVAL


def apply_default_index_settings(
    index_name: str,
    mapping: dict[str, Any],
    *,
    include_footprint_env: bool = True,
) -> dict[str, Any]:
    """Attach single-node replica and refresh defaults without clobbering explicit values."""
    index_settings = mapping.setdefault("settings", {})
    if isinstance(index_settings, dict):
        if fe_small():
            index_settings["number_of_replicas"] = 0
        else:
            index_settings.setdefault("number_of_replicas", default_number_of_replicas())
        shard_count = default_number_of_shards(index_name)
        if shard_count is not None:
            index_settings.setdefault("number_of_shards", shard_count)
        if (index_name or "").strip().lower() in HIGH_VOLUME_INDICES:
            index_settings.setdefault("refresh_interval", high_volume_refresh_interval())
    if include_footprint_env:
        from .es_footprint import apply_footprint_index_options

        apply_footprint_index_options(index_name, mapping)
    return mapping


def refresh_es_indices(es: Any, indices: str | Sequence[str]) -> bool:
    """Explicitly refresh one or more indices/aliases before downstream ES reads."""
    if es is None:
        return False
    if isinstance(indices, str):
        target = indices.strip()
    else:
        parts = [str(idx).strip() for idx in indices if idx and str(idx).strip()]
        target = ",".join(dict.fromkeys(parts))
    if not target:
        return False
    try:
        es.indices.refresh(index=target, ignore_unavailable=True, allow_no_indices=True)
        return True
    except Exception as exc:
        logger.warning("Explicit ES refresh failed for index=%s: %s", target, exc)
        return False
