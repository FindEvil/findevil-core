"""MemProcFS module / output allowlist for Find Evil Core memory analysis.

Spec v2 (#504 / #516): the engine runs through the Python API with no FUSE
mount and an explicit allowlist covering only process, network, module, and
suspicious-sign sources. Credential extraction, raw strings, and page contents
are out of scope.
"""

from __future__ import annotations

from typing import Iterable

# Logical sources the wrapper may read. Names are Find Evil Core kinds, not MemProcFS
# plugin filenames. Tickets 3–5 map process, network, module, and suspicious.
MEMPROCFS_MODULE_ALLOWLIST: frozenset[str] = frozenset(
    {
        "process",
        "network",
        "module",
        "suspicious",
    }
)

# Always-on Vmm argv for the memory worker / smoke. No FUSE mount point, no
# Python plugins, no Yara (avoids Elastic License 2.0 builtin rules), no
# Microsoft symbol-server egress unless the operator opts into online mode.
MEMPROCFS_VMM_BASE_ARGV: tuple[str, ...] = (
    "-disable-python",
    "-disable-yara",
    "-disable-yara-builtin",
)


def assert_module_allowlisted(kind: str) -> str:
    """Return *kind* if it is allowlisted; raise ValueError otherwise."""
    key = (kind or "").strip().lower()
    if key not in MEMPROCFS_MODULE_ALLOWLIST:
        raise ValueError(
            f"memory engine module {kind!r} is not allowlisted; "
            f"allowed: {sorted(MEMPROCFS_MODULE_ALLOWLIST)}"
        )
    return key


def build_vmm_argv(
    device_path: str,
    *,
    online_symbols: bool = False,
    extra: Iterable[str] | None = None,
) -> list[str]:
    """Build MemProcFS ``Vmm([...])`` argv for a file-backed dump.

    Offline (default): ``-disable-symbolserver`` so the worker needs no internet
    egress. Online: omit that flag so Microsoft symbol downloads may occur when
    the deployment allows egress.
    """
    if not device_path or not str(device_path).strip():
        raise ValueError("device_path is required")
    argv: list[str] = ["-device", str(device_path), *MEMPROCFS_VMM_BASE_ARGV]
    if not online_symbols:
        argv.append("-disable-symbolserver")
    if extra:
        argv.extend(str(x) for x in extra)
    return argv
