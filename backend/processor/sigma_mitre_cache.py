"""Recover pySigma's MITRE ATT&CK disk cache after a killed write.

pySigma pickles the ATT&CK dataset under ``~/.cache/pysigma/mitre_attack``.
diskcache creates the ``.val`` file before the pickle bytes are written. A
container restart in that window leaves a 0-byte file. The next boot calls
``pickle.load`` on it, raises ``EOFError``, and Django never finishes startup.
"""

from __future__ import annotations

import logging
import pickle
import shutil
from pathlib import Path

logger = logging.getLogger(__name__)

_CORRUPT = (EOFError, pickle.UnpicklingError)


def _cache_dir(mitre) -> Path:
    custom = getattr(mitre, "_custom_cache_dir", None)
    if custom is not None:
        return Path(custom)
    return Path(mitre._DEFAULT_CACHE_DIR)


def _close_cache(mitre) -> None:
    cache = getattr(mitre, "_cache", None)
    mitre._cache = None
    if cache is None:
        return
    try:
        cache.close()
    except Exception:
        logger.debug("pySigma MITRE cache close failed", exc_info=True)


def _drop_empty_values(cache_dir: Path) -> int:
    if not cache_dir.is_dir():
        return 0
    removed = 0
    for path in cache_dir.rglob("*.val"):
        try:
            if path.is_file() and path.stat().st_size == 0:
                path.unlink()
                removed += 1
        except OSError:
            logger.debug("could not remove empty cache file %s", path, exc_info=True)
    return removed


def _wipe(mitre) -> None:
    directory = _cache_dir(mitre)
    _close_cache(mitre)
    if directory.exists():
        shutil.rmtree(directory, ignore_errors=True)
    logger.warning("Cleared corrupt pySigma MITRE cache at %s", directory)


def _read_tactics(mitre) -> None:
    # Attribute access is what Django startup does via the ES|QL backend import.
    mitre.mitre_attack_tactics  # noqa: B018


def ensure_sigma_mitre_cache() -> None:
    """Drop a truncated MITRE cache and load it once so later imports succeed.

    No-ops when the cache directory does not exist yet, so test runs and fresh
    images do not download ATT&CK data during Django startup.
    """
    import sigma.data.mitre_attack as mitre

    directory = _cache_dir(mitre)
    if not directory.exists():
        return

    removed = _drop_empty_values(directory)
    if removed:
        logger.warning("Removed %s empty pySigma MITRE cache file(s)", removed)
        _close_cache(mitre)

    try:
        _read_tactics(mitre)
    except _CORRUPT:
        logger.warning("pySigma MITRE cache failed to unpickle; rebuilding")
        _wipe(mitre)
        _read_tactics(mitre)
