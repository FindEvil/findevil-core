"""Rule engine protocol for detection autoruns."""

from __future__ import annotations

from typing import Any, Protocol, TypedDict


class TranslatedRule(TypedDict):
    rule_id: str
    title: str
    level: str
    es_query: dict[str, Any]
    logsource: dict[str, Any]


class RuleEngine(Protocol):
    def translate(self, detection: Any) -> TranslatedRule: ...

    def supported(self, detection: Any) -> bool: ...
