"""In-memory Sigma selection checks for baseline hunt golden OCSF fixtures."""

from __future__ import annotations

from typing import Any

import yaml


def _value_at(doc: dict[str, Any], field: str) -> Any:
    cur: Any = doc
    for part in field.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _coerce_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _selection_matches(doc: dict[str, Any], selection: dict[str, Any]) -> bool:
    for field, expected in selection.items():
        if "|" in field:
            name, modifier = field.split("|", 1)
        else:
            name, modifier = field, "eq"
        actual = _value_at(doc, name)
        if modifier in ("eq", "equals"):
            if isinstance(expected, list):
                options = {str(x) for x in expected}
                if str(actual) not in options:
                    return False
            elif str(actual) != str(expected):
                return False
            continue
        if modifier == "contains":
            if isinstance(expected, list):
                hay = str(actual or "").lower()
                if not any(str(item).lower() in hay for item in expected):
                    return False
            elif str(expected).lower() not in str(actual or "").lower():
                return False
            continue
        if modifier == "startswith":
            items = _coerce_list(expected)
            hay = str(actual or "")
            if not any(hay.startswith(str(item)) for item in items):
                return False
            continue
        if modifier == "endswith":
            items = _coerce_list(expected)
            hay = str(actual or "")
            if not any(hay.endswith(str(item)) for item in items):
                return False
            continue
        if modifier == "in":
            options = {str(x) for x in _coerce_list(expected)}
            if str(actual) not in options:
                return False
            continue
        # Fallback: equality
        if actual != expected and str(actual) != str(expected):
            return False
    return True


def detection_docs_from_rule(content: str) -> list[dict[str, Any]]:
    return [doc for doc in yaml.safe_load_all(content) if isinstance(doc, dict) and "detection" in doc]


def named_selections(content: str) -> dict[str, dict[str, Any]]:
    docs = detection_docs_from_rule(content)
    if not docs:
        return {}
    detection = docs[0].get("detection") or {}
    out: dict[str, dict[str, Any]] = {}
    for key, value in detection.items():
        if key == "condition" or not isinstance(value, dict):
            continue
        out[key] = value
    return out


def doc_matches_named_selection(doc: dict[str, Any], content: str, selection_name: str) -> bool:
    selections = named_selections(content)
    block = selections.get(selection_name)
    if not block:
        return False
    return _selection_matches(doc, block)