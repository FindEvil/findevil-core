# Memory images use MemProcFS (Python API), a `memory` index, and presigned large uploads

Find Evil Core analyzes Windows memory images with a pinned **MemProcFS** + **LeechCore** engine in a dedicated `memory` worker image (amd64 and arm64). The engine runs through the **Python API only** (no FUSE mount, no `/dev/fuse`, no `SYS_ADMIN`). Records land in a new **`memory`** Artifact family / Search index with `kind` of `process`, `network`, `module`, or `suspicious`. Volatility 3 stays out (Gate 1). Large images use the existing **presigned / object-storage** upload path; the memory worker uses **disk-backed scratch**, not the 2 GiB ingest tmpfs.

## Spike outcomes (#516)

| Topic | Decision |
| --- | --- |
| Engine | MemProcFS **5.19.5** (release tag `v5.19`, stamp `20261123`). Superseded patch assets are fetched from the upstream `v5_archive` release when the current tag no longer hosts them; checksums stay pinned. |
| Install plan | **Pinned upstream Linux binaries** with SHA-256 (x64 + aarch64) for `vmm.so`, `leechcore.so`, and `info.db`. Spec v2 allows this; PyPI `memprocfs` wheels are x86_64-only, so pip + `--uploaded-prior-to=P5D` cannot cover Pilot arm64. linux/arm64 `vmmpyc.so` is **rebuilt** from the pinned MemProcFS v5.19 source tag: the upstream aarch64 module links `libpython3.7m` and cannot load on Python 3.12. |
| FUSE | **Not used.** Release `vmm.so` / `vmmpyc.so` do not need libfuse for the Python API. Image installs `libusb-1.0-0` and `liblz4-1` only. |
| Non-free | **`leechcore_driver.so` (closed-source ZDMA) is deleted** before the image ships. FPGA/live-device plugins and the FUSE CLI binary are omitted. |
| Symbols | Setting chooses **online** (Microsoft symbol server) vs **offline** (local cache + shipped `info.db`; `-disable-symbolserver`). Offline = no internet egress (compose-internal network only). PDBs are never committed. |
| `info.db` | From the same MemProcFS release tarball (SQLite; symbol/type offsets). Origin and licenses in `THIRD_PARTY_NOTICES.md` / `docs/memory/license-inventory.md`. Elastic License 2.0 builtin Yara rows are **not activated** (`-disable-yara`, `-disable-yara-builtin`; never pass `-license-accept-elastic-license-2.0`). |
| Module allowlist | Only `process`, `network`, `module`, `suspicious` (`processor.memory_engine.allowlist`). No credential plugins; no raw strings or page contents in records. |
| Public sample | Volatility Foundation `win-xp-laptop-2005-06-25.img.gz` — URL, SHA-256, and terms in `docs/memory/samples/manifest.json`. |
| Spec drift | **No Gate 1 re-approval:** engine remains MemProcFS; arm64 uses the Spec-allowed pinned binary path; sample was left to the spike. |

## OCSF class per `kind`

A memory image is a **point-in-time snapshot**. We still map rows to familiar Activity classes (same pattern as SRUM / UAL “Other”) so detections can filter on process, network, and module paths without inventing custom classes.

| `kind` | OCSF class | `class_uid` | Time field | Notes |
| --- | --- | --- | --- | --- |
| `process` | Process Activity | 1007 | Engine process create time → `time` / `process.created_time` | `activity_id` 1 (Launch) when create time is known; else 99 (Other). |
| `network` | Network Activity | 4001 | Connection time when the engine reports one | Stays in the **`memory`** index (`kind: network`), not the existing `network` Artifact family. |
| `module` | Module Activity | 1005 | Null unless the engine reports a load time | Pid + module path/base/size; no file bytes. |
| `suspicious` | Detection Finding | 2004 | Null unless the engine ties a time | Injected/unbacked executable memory and hidden/unlinked process signs only; linked to pid. |

**Considered options:** Device Inventory Info (5001) for all snapshot rows; stuffing every kind into Process Activity; a thin envelope with fields only under `unmapped`.

## Null-time records in time-range Search

When the engine has no time for a row, `time` is null and the record carries `capture_time_known: false`.

- **Unbounded Search** (no time range): include null-time memory records.
- **Bounded time-range Search:** exclude records with `capture_time_known: false` by default so a window does not silently pull timeless snapshot rows. Clients may pass `include_unknown_time=true` to include them.
- UI copy should say timeless memory rows are omitted from a time window unless the analyst includes unknown times.

## `memory` index vs existing `network` family

Connections from memory stay in **`memory`** with `kind: network`. The Detection **Log source** label that separates them from disk/pcap-style `network` is:

**Memory (live connections)**

Registration of that Log source row (ADR 0011 / `sigma_esql` fixture) is ticket 3 wiring, not this spike.

## Large-image upload and scratch (design for tickets 2+)

Today: `DIRECT_UPLOAD_MAX_BYTES` = 2 GiB, nginx `client_max_body_size 2g`, prod Celery scratch is a **2 GiB tmpfs** at `/tmp/fe-ingest`, global `CELERY_TASK_TIME_LIMIT` = 30 minutes, `UNZIP_LOCK_TTL_SECONDS` = 30 minutes.

For memory images (often multi-GB):

1. **Upload:** Collection packages larger than 2 GiB use the existing **presigned PUT** flow (`uploads/presign` → object storage → `uploads/complete`). Do not raise nginx/Django body limits to fit RAM dumps.
2. **Scratch:** The `memory` worker mounts a **disk-backed** volume (bind or named volume), not the shared 2 GiB ingest tmpfs. Size for peak image + decompress workspace.
3. **Time limit:** A **per-task** soft/hard limit on the memory Celery task (setting), independent of the global 30-minute default.
4. **Unzip lock TTL:** Size `UNZIP_LOCK_TTL_SECONDS` (or a memory-specific lock) so a multi-GB package unzip can finish; validate with the Spec’s ≥4 GiB package test in ticket 6.

## Glossary

Add **Memory image** and the `memory` Artifact family to `CONTEXT.md`. MemProcFS’s **FindEvil** plugin name is listed under Find Evil’s `_Avoid_` so product copy is not confused with the engine module.

## Follow-ups

Ticket 2: worker, queue, scratch, timeout, reclaim, routing. Tickets 3–5: record kinds. Ticket 6: docs/notices polish and the 4 GiB package test.
