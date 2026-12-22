"""Shared Sigma rule import helpers (detections-as-code + API)."""

from __future__ import annotations

import re
from typing import Any

import yaml
from django.db import transaction

from processor.models import Detection

MAX_RULE_CONTENT_BYTES = 256 * 1024
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.I,
)


def parse_sigma_yaml_id(content: str) -> str | None:
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError:
        return None
    if not isinstance(data, dict):
        return None
    rule_id = data.get("id")
    if rule_id and UUID_RE.match(str(rule_id)):
        return str(rule_id)
    return None


def parse_sigma_title(content: str, fallback: str) -> str:
    try:
        data = yaml.safe_load(content)
        if isinstance(data, dict) and data.get("title"):
            return str(data["title"])
    except yaml.YAMLError:
        pass
    return fallback


def validate_rule_content_size(content: str) -> None:
    if len(content.encode("utf-8")) > MAX_RULE_CONTENT_BYTES:
        raise ValueError(f"Rule content exceeds {MAX_RULE_CONTENT_BYTES} bytes")


@transaction.atomic
def import_sigma_rule_from_yaml(
    content: str,
    *,
    source_path: str = "",
    source_repo: str | None = None,
    category: str | None = None,
    description: str = "",
    reset_enabled: bool = False,
) -> tuple[Detection, bool]:
    """
    Upsert a Detection row from Sigma YAML content.
    Returns (detection, created).
    """
    validate_rule_content_size(content)
    stable_id = parse_sigma_yaml_id(content)
    name = parse_sigma_title(content, source_path or "sigma-rule")

    detection = None
    created = False

    if stable_id:
        detection = Detection.objects.filter(
            type="sigma",
            content__contains=f"id: {stable_id}",
        ).first()
        if detection is None:
            detection = Detection.objects.filter(
                type="sigma",
                content__contains=f"id: '{stable_id}'",
            ).first()

    if detection is None and source_path:
        detection = Detection.objects.filter(type="sigma", source_path=source_path).first()

    if detection is None:
        detection = Detection(
            name=name,
            type="sigma",
            content=content,
            description=description or f"Imported from {source_path or 'yaml'}",
            source_path=source_path or None,
            source_repo=source_repo,
            category=category,
            is_enabled=True,
        )
        detection.save()
        created = True
    else:
        detection.name = name
        detection.content = content
        if description:
            detection.description = description
        if source_path:
            detection.source_path = source_path
        if source_repo:
            detection.source_repo = source_repo
        if category:
            detection.category = category
        if reset_enabled:
            detection.is_enabled = True
        detection.save()

    return detection, created


def import_sigma_rules_from_directory(
    root_path: str,
    *,
    source_repo: str | None = None,
    dry_run: bool = False,
    exclude_dir_names: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Walk directory for .yml/.yaml sigma rules and import."""
    from pathlib import Path

    root = Path(root_path)
    skip_dirs = exclude_dir_names or frozenset()
    imported: list[dict[str, Any]] = []
    errors: list[str] = []

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in (".yml", ".yaml"):
            continue
        if any(part in skip_dirs for part in path.relative_to(root).parts):
            continue
        try:
            content = path.read_text(encoding="utf-8")
            validate_rule_content_size(content)
            rel = str(path.relative_to(root))
            category = path.parent.name if path.parent != root else None
            if dry_run:
                imported.append({"path": rel, "dry_run": True})
                continue
            detection, created = import_sigma_rule_from_yaml(
                content,
                source_path=rel,
                source_repo=source_repo,
                category=category,
            )
            imported.append(
                {
                    "id": detection.id,
                    "name": detection.name,
                    "path": rel,
                    "created": created,
                    "rule_id": detection.stable_rule_id(),
                }
            )
        except Exception as exc:
            errors.append(f"{path}: {exc}")

    return {"imported": imported, "errors": errors, "count": len(imported)}
