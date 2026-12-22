"""Shared constants for memory-image ingest (#517)."""

MEMORY_PARSER_NAME = "memory2es"
MEMORY_CELERY_QUEUE = "memory"
MEMORY_FILE_TYPE = "memory"

# Spec v2 size floor for raw dumps and signature-matched crash dumps (default 256 MiB).
DEFAULT_MEMORY_IMAGE_MIN_BYTES = 256 * 1024 * 1024

# Max crash re-queues after the first dispatch (#517: re-queue at most twice).
MEMORY_ENGINE_CRASH_RECLAIM_LIMIT = 2


def memory_engine_max_parse_attempts() -> int:
    """Initial dispatch plus ``MEMORY_ENGINE_CRASH_RECLAIM_LIMIT`` re-queues."""
    return MEMORY_ENGINE_CRASH_RECLAIM_LIMIT + 1


EXCLUDED_MEMORY_BASENAMES = frozenset(
    {
        "hiberfil.sys",
        "pagefile.sys",
        "swapfile.sys",
    }
)

MEMORY_RAW_EXTENSIONS = (".raw", ".mem", ".vmem", ".dmp")
