"""Walk a corpus and route each file with Find Evil Core's signature detector."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from processor.file_type_detector import RoutingDecision, route_file


@dataclass(frozen=True)
class CorpusItem:
    path: Path
    size_bytes: int
    decision: RoutingDecision


def iter_corpus_files(corpus_root: Path) -> Iterator[Path]:
    """Yield regular files under corpus_root (follows symlinks to files only)."""
    root = corpus_root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # Skip hidden / VCS noise
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            if name.startswith("."):
                continue
            path = Path(dirpath) / name
            if not path.is_file():
                continue
            yield path


def inventory_corpus(corpus_root: Path) -> list[CorpusItem]:
    items: list[CorpusItem] = []
    for path in sorted(iter_corpus_files(corpus_root)):
        try:
            size = path.stat().st_size
        except OSError:
            continue
        decision = route_file(str(path))
        items.append(CorpusItem(path=path, size_bytes=size, decision=decision))
    return items


def primary_parser(decision: RoutingDecision) -> Optional[str]:
    return decision.chosen_parser
