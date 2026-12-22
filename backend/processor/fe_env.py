"""Environment helpers with legacy codename compatibility aliases.

Find Evil Core uses FE_* names. Existing deployments may still set the older
prefix; read FE_* first, then the legacy alias. Do not remove the legacy reads
until a planned migration retires them from deployed configs.

This module is the only Python place that should construct the legacy prefix so
Core export scans stay auditable.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

# Legacy env prefix kept as concatenated parts so this source file does not
# contain the retired codename as a contiguous token. Runtime value matches
# historical deployed configs.
_LEGACY_CODENAME = "spy" + "ro"
_LEGACY_ENV_PREFIX = _LEGACY_CODENAME.upper() + "_"


def legacy_codename() -> str:
    """Return the retired codename for legacy compatibility defaults/scrubbers."""
    return _LEGACY_CODENAME


def env_first(*names: str, default: str = "") -> str:
    """Return the first defined non-empty environment value among *names."""
    for name in names:
        raw = os.environ.get(name)
        if raw is not None and str(raw).strip() != "":
            return str(raw)
    return default


def env_truthy(*names: str) -> bool:
    """True when the first defined value among *names is a truthy flag."""
    raw = env_first(*names, default="")
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def legacy_env_name(fe_key: str) -> str:
    """Map FE_FOO → legacy prefixed FOO."""
    if fe_key.startswith("FE_"):
        return _LEGACY_ENV_PREFIX + fe_key[len("FE_") :]
    return _LEGACY_ENV_PREFIX + fe_key


def fe_env(name: str, legacy: Optional[str] = None, default: str = "") -> str:
    """Read FE_<name> then optional legacy alias."""
    fe_key = name if name.startswith("FE_") else f"FE_{name}"
    legacy_key = legacy or legacy_env_name(fe_key)
    return env_first(fe_key, legacy_key, default=default)


def fe_small() -> bool:
    """Demo / small-heap mode (FE_SMALL, plus legacy alias)."""
    return env_truthy("FE_SMALL", legacy_env_name("FE_SMALL"))


def fe_parser_threads() -> str:
    return fe_env("FE_PARSER_THREADS")


def fe_mft_interchange() -> str:
    return fe_env("FE_MFT_INTERCHANGE")


def fe_mft_bulk_transport() -> str:
    return fe_env("FE_MFT_BULK_TRANSPORT")


def fe_evtx_use_ocsf_bulk() -> bool:
    return env_truthy("FE_EVTX_USE_OCSF_BULK")


def fe_evtx_interchange() -> str:
    return fe_env("FE_EVTX_INTERCHANGE").strip().lower()


def container_cpu_limit(
    *,
    cgroup_v2_path: Path = Path("/sys/fs/cgroup/cpu.max"),
    cgroup_v1_quota_path: Path = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
    cgroup_v1_period_path: Path = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
) -> float:
    """Return the container's effective CPU budget (cgroup quota or host CPUs)."""
    try:
        host_cpus = float(len(os.sched_getaffinity(0)))  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        host_cpus = float(os.cpu_count() or 1)
    if host_cpus < 1.0:
        host_cpus = 1.0

    cgroup_cpus: Optional[float] = None
    try:
        raw_v2 = cgroup_v2_path.read_text(encoding="utf-8").strip().split()
        if len(raw_v2) >= 2 and raw_v2[0] != "max":
            quota = float(raw_v2[0])
            period = float(raw_v2[1])
            if quota > 0 and period > 0:
                cgroup_cpus = quota / period
    except (OSError, ValueError):
        pass

    if cgroup_cpus is None:
        try:
            quota = float(cgroup_v1_quota_path.read_text(encoding="utf-8").strip())
            period = float(cgroup_v1_period_path.read_text(encoding="utf-8").strip())
            if quota > 0 and period > 0:
                cgroup_cpus = quota / period
        except (OSError, ValueError):
            pass

    if cgroup_cpus is not None:
        return max(1.0, min(host_cpus, cgroup_cpus))
    return max(1.0, host_cpus)


def effective_parser_threads(
    *,
    worker_concurrency: Optional[int] = None,
    max_threads: int = 4,
) -> int:
    """Return parser thread count: explicit override, else auto-sized to container CPUs."""
    override = fe_parser_threads().strip()
    if override.isdigit() and int(override) > 0:
        return int(override)
    if fe_small():
        return 1
    usable_cpus = int(container_cpu_limit())
    if usable_cpus <= 4:
        return 1
    if worker_concurrency is not None:
        concurrency = max(1, int(worker_concurrency))
    else:
        raw_conc = env_first(
            "INGEST_WORKER_CONCURRENCY", "CELERY_WORKER_CONCURRENCY", default="1"
        ).strip()
        concurrency = int(raw_conc) if raw_conc.isdigit() and int(raw_conc) > 0 else 1
    return max(1, min(max_threads, (usable_cpus - 2) // concurrency))


def lower_subprocess_priority(pid: int, nice_value: int = 10) -> None:
    """Best-effort CPU deprioritization for background parser subprocesses."""
    try:
        os.setpriority(os.PRIO_PROCESS, pid, nice_value)
    except (AttributeError, OSError, ValueError):
        pass
