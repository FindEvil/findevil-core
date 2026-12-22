"""Sigma rule autorun tier metadata from YAML tags (detections-as-code)."""

from __future__ import annotations

from enum import Enum
from typing import Any

import yaml

_AUTORUN_POST_PARSE_FALSE = frozenset({"false", "0", "no", "off"})


class SigmaAutorunTier(str, Enum):
    """Emission tier for post-parse non-EVTX autorun hits."""

    FINDING = "finding"
    SIGNAL = "signal"


def _normalized_sigma_tags(content: str) -> list[str]:
    try:
        data = yaml.safe_load(content or "")
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    tags = data.get("tags") or []
    if not isinstance(tags, list):
        return []
    return [str(tag).strip().lower() for tag in tags]


def sigma_autorun_tier_from_content(content: str) -> SigmaAutorunTier:
    """Parse default Finding tier vs Signal tier from Sigma ``tags``."""
    tags = _normalized_sigma_tags(content)
    if "signal_only" in tags:
        return SigmaAutorunTier.SIGNAL
    return SigmaAutorunTier.FINDING


def strip_autorun_metadata_tags_for_compile(content: str) -> str:
    """Remove tier/autorun tags that pySigma rejects before ES|QL compile."""
    try:
        loaded = list(yaml.safe_load_all(content or ""))
    except yaml.YAMLError:
        return content
    any_changed = False
    docs: list[dict] = []
    for doc in loaded:
        if doc is None:
            continue
        if not isinstance(doc, dict):
            return content
        doc_changed = False
        tags = doc.get("tags")
        if isinstance(tags, list):
            kept: list[Any] = []
            for tag in tags:
                lowered = str(tag).strip().lower()
                if lowered == "signal_only" or lowered.startswith("autorun.post_parse:"):
                    doc_changed = True
                    continue
                kept.append(tag)
            if doc_changed:
                any_changed = True
                if kept:
                    doc["tags"] = kept
                else:
                    doc.pop("tags", None)
        docs.append(doc)
    if not any_changed:
        return content
    parts = [yaml.safe_dump(doc, sort_keys=False) for doc in docs]
    return "---\n".join(parts)


def sigma_rule_eligible_for_post_parse_autorun(content: str) -> bool:
    """Whether the rule should run in debounced post-parse non-EVTX autorun."""
    tags = _normalized_sigma_tags(content)
    for tag in tags:
        if tag.startswith("autorun.post_parse:"):
            value = tag.split(":", 1)[1].strip()
            if value in _AUTORUN_POST_PARSE_FALSE:
                return False
    return True
