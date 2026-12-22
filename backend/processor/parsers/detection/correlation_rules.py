"""Load versioned declarative signal correlation rules from the repo."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[4]
_CORRELATION_RULES_DIR = _REPO_ROOT / "detections" / "correlation" / "rules"

_ENTITY_FIELDS = frozenset(
    {
        "user_account",
        "process_name",
        "process_path",
        "file_path",
        "ip_address",
        "file_hash",
    }
)


@dataclass(frozen=True)
class DeclarativeCorrelationRule:
    rule_id: str
    version: int
    title: str
    require_rule_ids: tuple[str, ...]
    entity: str
    time_window_minutes: int
    severity_id: int | None

    def time_window_ms(self) -> int:
        return max(1, self.time_window_minutes) * 60 * 1000


def _parse_rule_document(data: dict[str, Any], source: str) -> DeclarativeCorrelationRule | None:
    rule_id = str(data.get("id") or "").strip()
    if not rule_id:
        logger.warning("Correlation rule missing id in %s", source)
        return None
    try:
        version = int(data.get("version") or 1)
    except (TypeError, ValueError):
        version = 1
    title = str(data.get("title") or rule_id).strip()
    match = data.get("match") if isinstance(data.get("match"), dict) else {}
    entity = str(match.get("entity") or "file_path").strip()
    if entity not in _ENTITY_FIELDS:
        logger.warning(
            "Correlation rule %s has unsupported entity %s in %s",
            rule_id,
            entity,
            source,
        )
        return None
    try:
        window_min = int(match.get("time_window_minutes") or data.get("time_window_minutes") or 30)
    except (TypeError, ValueError):
        window_min = 30
    required_raw = data.get("require_rule_ids") or data.get("require_rules") or []
    if not isinstance(required_raw, list) or len(required_raw) < 2:
        logger.warning("Correlation rule %s needs at least two require_rule_ids in %s", rule_id, source)
        return None
    require_rule_ids: list[str] = []
    for item in required_raw:
        if isinstance(item, dict):
            rid = str(item.get("id") or "").strip()
        else:
            rid = str(item).strip()
        if rid:
            require_rule_ids.append(rid)
    if len(require_rule_ids) < 2:
        return None
    severity_id = None
    raw_sev = data.get("severity_id")
    if raw_sev is not None:
        try:
            severity_id = int(raw_sev)
        except (TypeError, ValueError):
            severity_id = None
    return DeclarativeCorrelationRule(
        rule_id=rule_id,
        version=version,
        title=title,
        require_rule_ids=tuple(require_rule_ids),
        entity=entity,
        time_window_minutes=max(1, window_min),
        severity_id=severity_id,
    )


@lru_cache(maxsize=1)
def load_declarative_correlation_rules() -> tuple[DeclarativeCorrelationRule, ...]:
    """Return declarative rules in stable file order (evaluated top to bottom)."""
    if not _CORRELATION_RULES_DIR.is_dir():
        return ()
    rules: list[DeclarativeCorrelationRule] = []
    for path in sorted(_CORRELATION_RULES_DIR.glob("*.yml")) + sorted(
        _CORRELATION_RULES_DIR.glob("*.yaml")
    ):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            logger.warning("Could not read correlation rule file %s", path)
            continue
        for doc in yaml.safe_load_all(text):
            if not isinstance(doc, dict):
                continue
            parsed = _parse_rule_document(doc, str(path))
            if parsed:
                rules.append(parsed)
    return tuple(rules)


def clear_correlation_rules_cache() -> None:
    load_declarative_correlation_rules.cache_clear()