# MemProcFS / LeechCore license inventory (#516 / #521)

Shipped-file inventory mirrored in [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md). Licenses checked against the MemProcFS **v5.19.6** Linux release `license_info_all.txt` and accompanying license files (2026-12-13). Find Evil Core remains AGPL-3.0-or-later.

## Ships in `backend/memory` image

| File / component | License | Notes |
| --- | --- | --- |
| `vmm.so`, `vmmpyc.so`, `memprocfs.py` | AGPL-3.0 | MemProcFS core + Python binding. linux/arm64 `vmmpyc.so` is rebuilt from the same AGPL v5.19 source tag because the upstream aarch64 module links libpython3.7. |
| `leechcore.so` | GPL-3.0 | LeechCore |
| `libMSCompression.so` | GPL-3.0 | MS compression helper |
| `libpdbcrust.so`, `libpdbcrust2.so` | Apache-2.0 or MIT | PDB rust helpers (`license_libpdbcrust.txt`) |
| `info.db` | Ship as MemProcFS release data | SQLite; type/symbol offsets for offline use. Bundled Elastic Yara rule rows are **not used** (Yara disabled; Elastic License 2.0 never accepted). |
| `LICENSE.txt`, `license_*.txt`, `license_info_all.txt` | Notices | Kept next to binaries |

Embedded contributions called out by upstream `license_info_all.txt`: LZ4 (BSD-2-Clause), Miniz (public domain), SQLite (public domain), community contributions (0BSD).

## Explicitly excluded (must not ship)

| File | License / status | Action |
| --- | --- | --- |
| `leechcore_driver.so` | **Closed-source** ZDMA driver | Deleted in Dockerfile |
| Windows-only Microsoft redistributables (`dbghelp.dll`, `symsrv.dll`, …) | Microsoft redistributable | Not present in Linux tarball |
| `vmmyara.so` / `vmmyara2.so` | BSD-3-Clause (YARA) | Omitted while Yara is disabled |
| Live-device plugins | GPL-3.0 | Omitted (unused) |
| FUSE `memprocfs` CLI | AGPL-3.0 | Omitted (Python API only) |

## Runtime distro packages

| Package | Typical license | Role |
| --- | --- | --- |
| `libusb-1.0-0` | LGPL-2.1-or-later | LeechCore USB support |
| `liblz4-1` | BSD-2-Clause | Compression (wiki dependency) |

## Public sample (not shipped in the image)

Fetched into `.cache/memory/` only. See `docs/memory/samples/manifest.json`.

## Counsel notes

1. Confirm shipping `info.db` while disabling Elastic Yara is acceptable (rules present but unused).
2. GPL-3.0 LeechCore + AGPL MemProcFS combined with AGPL Find Evil Core matches existing yarp/dfir-ntfs practice.
3. Volatility 3 / VSL remains out of scope until counsel reads the VSL wrapper clause (Gate 1).
