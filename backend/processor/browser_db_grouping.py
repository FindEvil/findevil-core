"""Classify SQLite sidecars that must not be parsed standalone.

The function name stays ``is_supporting_browser_db_path`` so existing callers
and tests keep working. It also treats ``~wal`` as a supporting file
(MpEngineDb collections sometimes use that suffix).
"""

from __future__ import annotations

import os

_SUPPORTING_SUFFIXES = ("-wal", "-shm", "-journal", "~wal")


def is_supporting_browser_db_path(path: str) -> bool:
    """True for SQLite WAL/SHM/journal siblings, including ``*~wal``."""
    basename = os.path.basename(path.replace("\\", "/")).lower()
    return basename.endswith(_SUPPORTING_SUFFIXES)
