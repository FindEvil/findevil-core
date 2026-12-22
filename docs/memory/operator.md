# Memory image analysis — operator notes

Parent: issue #504 (Spec v2). Engine: **MemProcFS** via the Python API (`vmmpyc.so` + `memprocfs.py`) in the **`memory`** Celery queue and `backend/memory` worker image. Volatility 3 is out of scope.

## Routing and size floor

| Input | v1 behavior |
| --- | --- |
| Extensions | `.raw`, `.mem`, `.vmem`, `.dmp` when size ≥ **256 MiB** (`MEMORY_IMAGE_MIN_BYTES`) |
| Crash dumps | `PAGEDUMP` / `PAGEDU64` signature match (renamed basenames OK) |
| Excluded | `hiberfil.sys`, `pagefile.sys`, `swapfile.sys`, generic `.img`, small minidumps |
| Queue | `memory` only (`memory2es`); disk parsers are unaffected |
| Host readiness | Memory parses **do not** block **Ready for Analysis** (other artifacts can finish first) |

See [parser-routing.md](../parser-routing.md) and `processor.memory_routing`.

## Symbols (online vs offline)

| Setting | Meaning |
| --- | --- |
| `MEMPROCFS_ONLINE_SYMBOLS=1` | Allow Microsoft symbol server egress at runtime (PDBs are never committed) |
| `MEMPROCFS_ONLINE_SYMBOLS=0` (default) | Offline mode: shipped **`info.db`** under `MEMPROCFS_HOME` is required; optional `MEMPROCFS_SYMBOL_CACHE_DIR` with pre-downloaded PDBs |
| `MEMPROCFS_FORENSIC_WAIT_SECONDS` | Max wait for FindEvil forensic progress before indexing without suspicious rows |

Offline deployments should ship `info.db` from the pinned MemProcFS release and populate `MEMPROCFS_SYMBOL_CACHE_DIR` when symbol-rich fields are required without internet egress. Yara and Elastic License 2.0 rules stay **disabled**.

## Resource limits

| Setting | Default | Role |
| --- | --- | --- |
| `MEMORY_TASK_SOFT_TIME_LIMIT` | 4 h | Celery soft limit for `memory2es` |
| `MEMORY_SUBPROCESS_RLIMIT_KB` | 0 (unlimited) | Optional RLIMIT_AS for the MemProcFS subprocess |
| `MEMORY_SCRATCH_ROOT` | `/var/fe-memory-scratch` | Disk-backed scratch in the memory worker |
| `UNZIP_LOCK_TTL_SECONDS` | 90 min | Offline Collection unzip lock — size for multi-GB packages |

## Shipped engine files

Every binary shipped in the memory worker image is listed with its license in [`license-inventory.md`](license-inventory.md) and [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md). The closed-source `leechcore_driver.so` is **removed** at image build and must never ship.

## Public samples

Integration tests fetch the pinned Volatility Foundation XP laptop sample documented in [`samples/manifest.json`](samples/manifest.json) into `.cache/memory/` only. Logs must cite URL, SHA-256, and terms — never commit dumps or PDBs.