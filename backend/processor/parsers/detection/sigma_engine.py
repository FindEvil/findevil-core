"""Sigma rule engine adapter for detection autoruns."""

from __future__ import annotations

import logging
from typing import Any

import yaml
from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule

from processor.parsers.ocsf import ocsf_pipeline
from processor.parsers.sigma_evtx_query import expand_evtx_4624_class_uid_filters

from .rule_engine import TranslatedRule

logger = logging.getLogger(__name__)

MAX_RULE_CONTENT_BYTES = 256 * 1024

SUPPORTED_SIGMA_TYPES = {"sigma"}

# Autorun only indexes Windows EVTX today. Explicit non-Windows products must not
# run as unrestricted text queries (e.g. Linux "crontab" keywords vs PS 4104).
EVTX_COMPATIBLE_PRODUCTS = frozenset({"", "windows"})


def is_evtx_compatible_logsource(logsource: dict[str, Any] | None) -> bool:
    """True when Sigma logsource can sensibly match Windows EVTX autorun targets."""
    if not logsource:
        return True
    product = (logsource.get("product") or "").strip().lower()
    if product not in EVTX_COMPATIBLE_PRODUCTS:
        return False
    from processor.parsers.detection.sigma_esql import canonical_compile_index

    artifact_index = canonical_compile_index(logsource.get("category"))
    if artifact_index and artifact_index != "evtx":
        return False
    return True


def is_evtx_compatible_sigma_content(content: str) -> bool:
    """Lightweight YAML logsource gate (no full pySigma pipeline)."""
    try:
        data = yaml.safe_load(content)
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    ls = data.get("logsource")
    if ls is None:
        return True
    if not isinstance(ls, dict):
        return False
    return is_evtx_compatible_logsource(ls)


class SigmaRuleEngine:
    """Translate stored Sigma Detection rows to scoped Elasticsearch queries."""

    def supported(self, detection: Any) -> bool:
        if getattr(detection, "type", None) != "sigma":
            return False
        if not getattr(detection, "is_enabled", True):
            return False
        content = getattr(detection, "content", "") or ""
        if len(content.encode("utf-8")) > MAX_RULE_CONTENT_BYTES:
            return False
        if not is_evtx_compatible_sigma_content(content):
            return False
        try:
            self._parse_and_pipeline(content)
            return True
        except SigmaError as exc:
            logger.debug("Unsupported sigma rule %s: %s", getattr(detection, "id", None), exc)
            return False
        except Exception as exc:
            logger.debug("Sigma rule parse failed %s: %s", getattr(detection, "id", None), exc)
            return False

    def translate(self, detection: Any) -> TranslatedRule:
        content = detection.content or ""
        if not is_evtx_compatible_sigma_content(content):
            raise SigmaError("Rule logsource is incompatible with Windows EVTX autorun")
        processed = self._parse_and_pipeline(content)
        lucene_backend = LuceneBackend()
        queries = lucene_backend.convert(SigmaCollection([processed]))
        if not queries:
            raise SigmaError("Rule produced no query")
        lucene_query = str(queries[0])
        es_query: dict[str, Any] = {
            "query_string": {
                "query": lucene_query,
                "default_operator": "AND",
            }
        }
        es_query = expand_evtx_4624_class_uid_filters(es_query)

        logsource = processed.logsource
        logsource_dict: dict[str, Any] = {}
        if logsource:
            logsource_dict = {
                "product": logsource.product,
                "category": logsource.category,
                "service": logsource.service,
            }

        return TranslatedRule(
            rule_id=detection.stable_rule_id(),
            title=processed.title or detection.name,
            level=str(processed.level.name).lower() if processed.level else "medium",
            es_query=es_query,
            logsource=logsource_dict,
        )

    def _parse_and_pipeline(self, content: str) -> SigmaRule:
        rule = SigmaRule.from_yaml(content)
        pipeline = ocsf_pipeline()
        return pipeline.apply(rule)


def inject_tenant_scope(
    es_query: dict[str, Any],
    *,
    case_name: str,
    system_name: str | None = None,
) -> dict[str, Any]:
    """Wrap translated query with mandatory tenant filters (REQ-ENG-004)."""
    filters: list[Any] = [
        {"term": {"case_name": case_name}},
        {"term": {"type": "evtx"}},
    ]
    if system_name:
        filters.append({"term": {"system_name": system_name}})
    return {"bool": {"must": [es_query], "filter": filters}}
