# Memory images spike (#516)

Parent: issue #504 (Spec v2 + Ryan’s Gate 1 decisions). This spike proves the engine build and records decisions in [ADR 0016](../adr/0016-memory-image-analysis-memprocfs.md). **No production ingest behavior changes.**

## Engine: MemProcFS 5.19.5 (pinned release binaries)

| Arch | Artifact | SHA-256 |
| --- | --- | --- |
| linux/amd64 | `MemProcFS_files_and_binaries_v5.19.5-linux_x64-20261123.tar.gz` | `6683b0c0548b8fb8352477da7e03d821f128e45d3f5c6836b605961eca4e07ed` |
| linux/arm64 | `MemProcFS_files_and_binaries_v5.19.5-linux_aarch64-20261123.tar.gz` | `109e7cee5846d50c3a79e334486764a75c9419657528e96bc79445fc1b6f85c7` |

Release: <https://github.com/ufrisk/MemProcFS/releases/tag/v5.19>. When a later patch replaces those assets on the current tag, `scripts/memory/fetch_memprocfs.sh` downloads the same pinned filenames from the [v5 release archive](https://github.com/ufrisk/MemProcFS/releases/tag/v5_archive) and still checks the SHA-256 pins above.

**Why binaries instead of an in-image source build:** Spec v2 allows a pinned upstream binary with checksum. PyPI `memprocfs` wheels are manylinux x86_64 / win_amd64 only. Pilot is ARM. Building LeechCore + MemProcFS from source under QEMU is slower and less reproducible than verifying the upstream aarch64/x64 tarballs Ulf Frisk already publishes.

**arm64 Python binding:** the pinned aarch64 `vmmpyc.so` has `DT_NEEDED` `libpython3.7m.so.1.0`. Importing it on the worker’s Python 3.12 fails with `libpython3.7m.so.1.0: cannot open shared object file`. The x64 module leaves CPython symbols undefined and loads in-process. linux/arm64 therefore keeps `vmm.so`, `leechcore.so`, and `info.db` from the checksum-pinned aarch64 tarball, and rebuilds only `vmmpyc.so` from the MemProcFS **v5.19** source tag (`https://github.com/ufrisk/MemProcFS/archive/refs/tags/v5.19.tar.gz`, SHA-256 `2720188562896abf26d46559c5646a41175de1fec18cb80ba664908c1909fdb4`) via `scripts/memory/rebuild_vmmpyc_arm64.sh`. The rebuild drops the upstream `-lpython` link so the module matches the working x64 binding. Spec v2 already allows a pinned source build; the engine, sample, and Python-API plan stay MemProcFS.

**Python API, no FUSE:** release `vmm.so` and the binding used in the image do not require libfuse. The worker image does not install FUSE, does not mount, and does not need `SYS_ADMIN`. Runtime packages: `libusb-1.0-0`, `liblz4-1`.

Image fetch is `scripts/memory/fetch_memprocfs.sh`, run with **bash** (Debian slim `/bin/sh` is dash and rejects `set -o pipefail`).

**Supply-chain note:** this image does **not** `pip install memprocfs`. That avoids the `backend/Dockerfile` pip `--uploaded-prior-to=P5D` path and the build-essential purge; native code comes only from the checksum-pinned tarball.

## Stripped / excluded from the image

| Path | Reason |
| --- | --- |
| `leechcore_driver.so` | Closed-source ZDMA driver (`license_info_all.txt`) — **blocker if shipped** |
| `leechcore_device_*.so`, `leechcore_ft601_driver_linux.so` | Live/FPGA devices unused for file-backed dumps |
| `memprocfs` (CLI) | FUSE wrapper unused |
| `vmmyara.so`, `vmmyara2.so` | Yara disabled for v1 |
| `plugins/` | Python plugins disabled (`-disable-python`) |

## Module allowlist

`backend/processor/memory_engine/allowlist.py`: `process`, `network`, `module`, `suspicious` only. Vmm argv always includes `-disable-python`, `-disable-yara`, `-disable-yara-builtin`, and (offline) `-disable-symbolserver`.

## Symbols and `info.db`

- **Online:** omit `-disable-symbolserver` when the deployment allows egress to the Microsoft symbol server.
- **Offline:** `-disable-symbolserver`; ship `info.db` from the release; operator-filled PDB cache later. Empty cache + missing offsets → clear FAILED (ticket 2).
- **`info.db` origin:** MemProcFS release files tarball; SQLite DB of type/symbol offsets (and unused Elastic Yara rows — never accept Elastic License 2.0 in Find Evil Core).

## Public sample

Manifest: [`samples/manifest.json`](samples/manifest.json)

| Field | Value |
| --- | --- |
| URL | `https://downloads.volatilityfoundation.org/volatility3/images/win-xp-laptop-2005-06-25.img.gz` |
| SHA-256 (gz) | `4cbdd5725adbb9505c8b3f4a51f0f042bac8dd53bf1dcc4b3bb7c71a6c8a74cd` |
| SHA-256 (raw) | `c4aeeb1b461378eef796944884d1d60adaa99cbae4d035923c144b08deee1e6e` |
| Terms | Volatility Foundation public testing sample; NPS/Digital Corpora-era image; Digital Corpora original scenario materials CC0-1.0 |

Fetch (gitignored cache):

```bash
python scripts/memory/fetch_sample.py
```

Smoke (after image build):

```bash
python scripts/memory/smoke_memprocfs.py \
  --device .cache/memory/volatility-win-xp-laptop-2005-06-25/win-xp-laptop-2005-06-25.img \
  --engine-home /opt/memprocfs
```

Local proof on this spike (amd64 host): MemProcFS listed **43** processes including `System` and `lsass.exe` with no FUSE and with `-disable-symbolserver`.

## Large-upload path (design only)

See ADR 0016: presigned object storage above 2 GiB; disk-backed memory-worker scratch; per-task time limit; unzip lock TTL sized for multi-GB packages. Implementation is ticket 2+.

## Shipped after this spike

Production memory ingest (MemProcFS engine, Celery, Elasticsearch) is documented in [ADR 0016](../adr/0016-memory-image-analysis-memprocfs.md). OCSF shapes for **process**, **network**, and **module** rows on the `memory` index: [`backend/processor/parsers/memory/OCSF_SCHEMA.md`](../backend/processor/parsers/memory/OCSF_SCHEMA.md) (#518 / #519). UI formatters live under `frontend/findevilanalyzer/lib/formatters/memory.tsx`.

## Explicit non-goals (original spike scope)

- Volatility 3
- No Linux/macOS memory, hibernation, pagefile, VMware snapshots
- No client / triage data; placeholders only (`contoso`, `WS-01`)
- No committed memory images, PDBs, or engine binaries
