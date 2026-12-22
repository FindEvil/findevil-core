"""Versioned baseline hunt Sigma rules (git) compiled to ES|QL for triage HM-2b."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import yaml

from processor.parsers.detection.sigma_esql import (
    compile_sigma_to_esql,
    execute_esql_query,
    hits_from_esql_response,
    inject_esql_tenant_scope,
    records_from_esql_response,
)
from processor.user_artifacts import get_case_name_for_es

logger = logging.getLogger(__name__)

_BASELINE_FAMILY_TAG = re.compile(r"^baseline\.family\.([a-z0-9_]+)$", re.IGNORECASE)

# Order preserved for triage seed messaging and lead ranking (see baseline_evidence_hunt).
BASELINE_HUNT_FAMILIES: tuple[str, ...] = (
    "4104_encoded",
    "persistence_services",
    "scheduled_tasks",
    "ransomware_tamper",
    "ransomware_notes",
    "rmm_presence",
    "autoruns_prefetch",
    "autoruns_registry",
    "ntfs_mass_extension_burst",
    "ntfs_si_fn_timestomp",
    "ntfs_suspicious_ads",
)

_REPO_BASELINE_DIR = (
    Path(__file__).resolve().parents[4] / "detections" / "sigma" / "core" / "baseline"
)


@dataclass(frozen=True)
class BaselineHuntRule:
    family: str
    source_path: str
    content: str
    rule_id: str | None
    title: str | None
    index: str | None


def _baseline_rules_root() -> Path:
    return _REPO_BASELINE_DIR


def _family_from_tags(tags: Any) -> str | None:
    if not isinstance(tags, list):
        return None
    for raw in tags:
        tag = str(raw or "").strip()
        match = _BASELINE_FAMILY_TAG.match(tag)
        if match:
            return match.group(1).lower()
    return None


def _family_from_docs(docs: list[dict[str, Any]]) -> str | None:
    for doc in docs:
        fam = _family_from_tags(doc.get("tags"))
        if fam:
            return fam
    return None


def _parse_rule_file(path: Path) -> tuple[BaselineHuntRule | None, str | None]:
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"{path}: read failed: {exc}"
    try:
        docs = [d for d in yaml.safe_load_all(content) if isinstance(d, dict)]
    except yaml.YAMLError as exc:
        return None, f"{path}: invalid YAML: {exc}"
    if not docs:
        return None, f"{path}: empty rule"
    family = _family_from_docs(docs)
    if not family:
        return None, f"{path}: missing baseline.family.* tag"
    primary = next((d for d in docs if "detection" in d), docs[0])
    rule_id = str(primary.get("id") or "").strip() or None
    title = str(primary.get("title") or "").strip() or None
    return (
        BaselineHuntRule(
            family=family,
            source_path=str(path.relative_to(_baseline_rules_root().parent.parent)),
            content=content,
            rule_id=rule_id,
            title=title,
            index=None,
        ),
        None,
    )


@lru_cache(maxsize=1)
def load_baseline_hunt_rules() -> tuple[BaselineHuntRule, ...]:
    root = _baseline_rules_root()
    if not root.is_dir():
        logger.warning("Baseline hunt rules directory missing: %s", root)
        return ()
    rules: list[BaselineHuntRule] = []
    errors: list[str] = []
    for path in sorted(root.rglob("*.yml")):
        rule, err = _parse_rule_file(path)
        if err:
            errors.append(err)
            continue
        if rule is not None:
            rules.append(rule)
    for path in sorted(root.rglob("*.yaml")):
        rule, err = _parse_rule_file(path)
        if err:
            errors.append(err)
            continue
        if rule is not None:
            rules.append(rule)
    if errors:
        logger.warning("Baseline hunt rule load issues: %s", "; ".join(errors[:8]))
    return tuple(rules)


def rules_for_family(family: str) -> list[BaselineHuntRule]:
    fam = (family or "").strip().lower()
    return [r for r in load_baseline_hunt_rules() if r.family == fam]


def baseline_hunt_search_args(hosts: list[str]) -> list[tuple[str, dict[str, Any]]]:
    """Arguments for search_org baseline ES|QL hunts (one row per family, in stable order)."""
    hosts = [h.strip() for h in hosts if str(h or "").strip()][:4]
    seen: set[str] = set()
    specs: list[tuple[str, dict[str, Any]]] = []
    for family in BASELINE_HUNT_FAMILIES:
        if family in seen:
            continue
        if not rules_for_family(family):
            continue
        seen.add(family)
        indices = _indices_for_family(family)
        specs.append(
            (
                family,
                {
                    "baseline_esql_family": family,
                    "baseline_hosts": hosts,
                    "indices": indices,
                    "size": _default_size_for_family(family),
                    # Placeholder; executor ignores query when baseline_esql_family is set.
                    "query": {"match_all": {}},
                },
            )
        )
    return specs


def _default_size_for_family(family: str) -> int:
    if family in {"ransomware_tamper", "ransomware_notes"}:
        return 12
    return 8


def _indices_for_family(family: str) -> list[str]:
    mapping: dict[str, list[str]] = {
        "4104_encoded": ["evtx"],
        "persistence_services": ["evtx"],
        "scheduled_tasks": ["evtx"],
        "ransomware_tamper": ["evtx"],
        "ransomware_notes": ["mft", "usnjrnl"],
        "rmm_presence": ["evtx"],
        "autoruns_prefetch": ["prefetch", "amcache"],
        "autoruns_registry": ["registry"],
        "ntfs_mass_extension_burst": ["mft", "usnjrnl"],
        "ntfs_si_fn_timestomp": ["mft"],
        "ntfs_suspicious_ads": ["mft", "usnjrnl"],
    }
    return list(mapping.get(family, ["evtx"]))


def _host_variants(hosts: Iterable[str]) -> list[str]:
    out: list[str] = []
    for host in hosts:
        h = str(host or "").strip()
        if not h:
            continue
        short = h.split(".", 1)[0]
        for candidate in (h, short):
            if candidate and candidate not in out:
                out.append(candidate)
    return out


def inject_esql_baseline_host_scope(esql: str, hosts: list[str]) -> str:
    """Narrow ES|QL to triage host labels (short + FQDN) without requiring drive letters."""
    variants = _host_variants(hosts)
    if not variants:
        return esql
    literals = ", ".join(json.dumps(v) for v in variants)
    clause = f"system_name in ({literals})"
    parts = esql.split("|", 1)
    head = parts[0].rstrip()
    rest = parts[1].lstrip() if len(parts) > 1 else ""
    scoped = f"{head} | where {clause}"
    if rest:
        scoped = f"{scoped} | {rest}"
    return scoped


def _compile_family_rule(rule: BaselineHuntRule):
    result = compile_sigma_to_esql(rule.content)
    if not result.valid or not result.esql or not result.index:
        raise ValueError(f"compile failed for {rule.source_path}: {result.errors}")
    return result


@lru_cache(maxsize=128)
def compiled_esql_for_family(family: str) -> tuple[str, str] | None:
    """Return (index, esql) for the first compiles-ok rule in a family."""
    for rule in rules_for_family(family):
        try:
            result = _compile_family_rule(rule)
        except ValueError as exc:
            logger.debug("%s", exc)
            continue
        return result.index, result.esql
    return None


def run_baseline_esql_family(
    *,
    family: str,
    organization: Any,
    hosts: list[str],
    size: int,
    indices: list[str] | None = None,
) -> dict[str, Any]:
    """Execute all baseline rules for a family; merge hits (dedupe by _id)."""
    case_name = get_case_name_for_es(organization)
    allowed = {str(i).strip().lower() for i in (indices or []) if str(i or "").strip()}
    merged: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    total = 0
    cap = max(1, min(50, int(size)))

    for rule in rules_for_family(family):
        try:
            result = _compile_family_rule(rule)
        except ValueError:
            continue
        index = (result.index or "").lower()
        if allowed and index not in allowed:
            continue
        esql = inject_esql_baseline_host_scope(result.esql or "", hosts)
        esql = inject_esql_tenant_scope(
            esql,
            case_name=case_name,
            system_name=None,
            size=cap,
        )
        try:
            raw = execute_esql_query(esql)
        except Exception as exc:
            logger.warning("baseline ES|QL failed family=%s rule=%s: %s", family, rule.rule_id, exc)
            continue
        data = raw if isinstance(raw, dict) else {}
        # Stats correlations return synthetic rows — prefer record shape for search_blob.
        records = records_from_esql_response(data, result.index or index)
        if records:
            for row in records:
                doc_id = str(row.get("_id") or "").strip()
                key = doc_id or str(row.get("search_blob") or "")[:120]
                if key in seen_ids:
                    continue
                seen_ids.add(key)
                merged.append(
                    {
                        "_index": row.get("index") or result.index,
                        "_id": doc_id or key[:64],
                        "hostname": row.get("system_name") or "",
                        "event_code": "",
                        "search_blob": row.get("search_blob") or "",
                    }
                )
                if len(merged) >= cap:
                    break
            total += int(data.get("values") and len(data.get("values") or []) or len(records))
        else:
            hits = hits_from_esql_response(data, result.index or index)
            for hit in hits:
                doc_id = str(hit.get("_id") or "").strip()
                if doc_id in seen_ids:
                    continue
                seen_ids.add(doc_id)
                source = hit.get("_source") if isinstance(hit.get("_source"), dict) else {}
                merged.append(
                    {
                        "_index": hit.get("_index") or result.index,
                        "_id": doc_id,
                        "hostname": str(source.get("system_name") or source.get("hostname") or ""),
                        "event_code": _event_code_from_source(source),
                        "search_blob": str(source.get("search_blob") or "")[:4000],
                        "_source": source,
                    }
                )
                if len(merged) >= cap:
                    break
            total += len(hits)
        if len(merged) >= cap:
            break

    return {"total": max(total, len(merged)), "hits": merged[:cap], "case_name_forced": True}


def _event_code_from_source(src: dict[str, Any]) -> str:
    meta = src.get("metadata")
    if isinstance(meta, dict) and meta.get("event_code") is not None:
        return str(meta.get("event_code"))
    if src.get("event_code") is not None:
        return str(src.get("event_code"))
    return ""


def clear_baseline_hunt_caches() -> None:
    load_baseline_hunt_rules.cache_clear()
    compiled_esql_for_family.cache_clear()