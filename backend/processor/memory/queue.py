"""Memory-queue depth helpers (#517)."""

from __future__ import annotations

from django.db.models import Q

from processor.memory.constants import MEMORY_PARSER_NAME
from processor.models import ProcessedFile


def memory_queue_position(processed_file: ProcessedFile) -> int | None:
    """1-based position in the deployment-wide memory queue, or 0 when running."""
    if processed_file.parser_name != MEMORY_PARSER_NAME:
        return None
    if processed_file.status == "PARSING":
        return 0
    if processed_file.status != "PENDING":
        return None

    ts = processed_file.started_at
    if ts is None:
        ahead = ProcessedFile.objects.filter(
            parser_name=MEMORY_PARSER_NAME,
            status="PARSING",
        ).count()
        ahead += (
            ProcessedFile.objects.filter(
                parser_name=MEMORY_PARSER_NAME,
                status="PENDING",
            )
            .exclude(pk=processed_file.pk)
            .count()
        )
        return ahead + 1

    older = (
        Q(status="PARSING")
        | Q(
            status="PENDING",
            started_at__lt=ts,
        )
        | Q(status="PENDING", started_at=ts, id__lt=processed_file.id)
    )
    ahead = (
        ProcessedFile.objects.filter(parser_name=MEMORY_PARSER_NAME)
        .exclude(pk=processed_file.pk)
        .filter(older)
        .count()
    )
    return ahead + 1
