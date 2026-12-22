"""Flag-gated Elasticsearch index footprint options for evtx-v2 and mft (#670 T9).

Variants are used by the footprint measurement harness with explicit labels.
Production applies the same knobs only when FE_* flags are set (default off).
"""

from __future__ import annotations

import copy
import logging
from typing import Any, Final

from processor.fe_env import env_truthy, legacy_env_name

logger = logging.getLogger(__name__)

FOOTPRINT_ELIGIBLE_INDICES: Final[frozenset[str]] = frozenset({"evtx-v2", "mft"})

VARIANT_BASELINE: Final[str] = "baseline"
VARIANT_CODEC: Final[str] = "codec"
VARIANT_DROP_DUP: Final[str] = "drop_dup"
VARIANT_STORAGE: Final[str] = "storage"
VARIANT_COMBINED: Final[str] = "combined"

FOOTPRINT_VARIANTS: Final[tuple[str, ...]] = (
    VARIANT_BASELINE,
    VARIANT_CODEC,
    VARIANT_DROP_DUP,
    VARIANT_STORAGE,
    VARIANT_COMBINED,
)

# OCSF mirrors cmd_line on command_line; index only cmd_line to save space.
_DROP_DUP_FIELD_NAMES: Final[frozenset[str]] = frozenset({"command_line"})


def _combined_enabled() -> bool:
    return env_truthy("FE_ES_FOOTPRINT_COMBINED", legacy_env_name("FE_ES_FOOTPRINT_COMBINED"))


def footprint_codec_enabled() -> bool:
    return _combined_enabled() or env_truthy(
        "FE_ES_INDEX_CODEC_BEST_COMPRESSION",
        legacy_env_name("FE_ES_INDEX_CODEC_BEST_COMPRESSION"),
    )


def footprint_drop_duplicate_fields_enabled() -> bool:
    return _combined_enabled() or env_truthy(
        "FE_ES_FOOTPRINT_DROP_DUPLICATE_FIELDS",
        legacy_env_name("FE_ES_FOOTPRINT_DROP_DUPLICATE_FIELDS"),
    )


def footprint_text_storage_opts_enabled() -> bool:
    return _combined_enabled() or env_truthy(
        "FE_ES_FOOTPRINT_TEXT_STORAGE_OPTS",
        legacy_env_name("FE_ES_FOOTPRINT_TEXT_STORAGE_OPTS"),
    )


def _variant_uses_codec(variant: str | None) -> bool:
    if variant is None:
        return footprint_codec_enabled()
    return variant in (VARIANT_CODEC, VARIANT_COMBINED)


def _variant_drops_dup(variant: str | None) -> bool:
    if variant is None:
        return footprint_drop_duplicate_fields_enabled()
    return variant in (VARIANT_DROP_DUP, VARIANT_COMBINED)


def _variant_storage(variant: str | None) -> bool:
    if variant is None:
        return footprint_text_storage_opts_enabled()
    return variant in (VARIANT_STORAGE, VARIANT_COMBINED)


def eligible_footprint_index(index_name: str) -> bool:
    return (index_name or "").strip().lower() in FOOTPRINT_ELIGIBLE_INDICES


def apply_footprint_index_options(
    index_name: str,
    mapping: dict[str, Any],
    *,
    variant: str | None = None,
) -> dict[str, Any]:
    """Attach codec / mapping footprint options (mutates ``mapping`` in place)."""
    if not eligible_footprint_index(index_name):
        return mapping
    settings = mapping.setdefault("settings", {})
    if not isinstance(settings, dict):
        return mapping
    if _variant_uses_codec(variant):
        settings["codec"] = "best_compression"
        logger.debug("footprint: best_compression codec for index=%s", index_name)
    if _variant_drops_dup(variant):
        _disable_duplicate_field_mappings(mapping)
    if _variant_storage(variant):
        _apply_text_storage_opts(mapping)
    return mapping


def _disable_duplicate_field_mappings(mapping: dict[str, Any]) -> None:
    mappings = mapping.get("mappings")
    if not isinstance(mappings, dict):
        return
    props = mappings.get("properties")
    if isinstance(props, dict):
        _walk_properties_disable_names(props)


def _walk_properties_disable_names(props: dict[str, Any]) -> None:
    for key, node in list(props.items()):
        if not isinstance(node, dict):
            continue
        if key in _DROP_DUP_FIELD_NAMES:
            node["enabled"] = False
            continue
        nested = node.get("properties")
        if isinstance(nested, dict):
            _walk_properties_disable_names(nested)


def _apply_text_storage_opts(mapping: dict[str, Any]) -> None:
    mappings = mapping.get("mappings")
    if not isinstance(mappings, dict):
        return
    props = mappings.get("properties")
    if isinstance(props, dict):
        _walk_text_storage(props)


def _walk_text_storage(props: dict[str, Any]) -> None:
    for node in props.values():
        if not isinstance(node, dict):
            continue
        if node.get("type") == "text":
            node.setdefault("norms", False)
            node.setdefault("index_options", "docs")
            fields = node.get("fields")
            if isinstance(fields, dict):
                for sub in fields.values():
                    if isinstance(sub, dict) and sub.get("type") == "keyword":
                        # Keyword subfields remain sortable/aggregatable.
                        sub.setdefault("doc_values", True)
            node.setdefault("doc_values", False)
        nested = node.get("properties")
        if isinstance(nested, dict):
            _walk_text_storage(nested)


def prepare_index_body_for_variant(
    index_name: str,
    base_mapping: dict[str, Any],
    variant: str,
    *,
    apply_defaults: Any = None,
    merge_search_blob: Any = None,
) -> dict[str, Any]:
    """Deep-copy base parser mapping and apply default + footprint variant settings."""
    from .es_index_settings import apply_default_index_settings
    from .search_blob import merge_search_blob_mapping

    defaults_fn = apply_defaults or apply_default_index_settings
    blob_fn = merge_search_blob or merge_search_blob_mapping

    body = copy.deepcopy(base_mapping)
    blob_fn(body)
    defaults_fn(index_name, body, include_footprint_env=False)
    if variant != VARIANT_BASELINE:
        apply_footprint_index_options(index_name, body, variant=variant)
    return body
