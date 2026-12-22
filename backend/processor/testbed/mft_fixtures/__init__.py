"""Clean-room synthetic $MFT fixtures (#348).

Built from the published NTFS FILE-record layout (Microsoft
``FILE_RECORD_SEGMENT_HEADER`` / public MFT byte maps). Does **not** call
``fe-mft --generate``.
"""

from .builder import (
    RECORD_SIZE,
    build_action_parity_fixtures,
    build_all_fixtures,
    write_fixture_catalog,
)

__all__ = [
    "RECORD_SIZE",
    "build_action_parity_fixtures",
    "build_all_fixtures",
    "write_fixture_catalog",
]
