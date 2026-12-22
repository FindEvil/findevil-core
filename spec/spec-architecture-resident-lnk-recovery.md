---
title: Resident LNK Recovery — FileVault → LNK Index
version: 1.0
date_created: 2026-08-03
last_updated: 2026-08-03
owner: Platform / Spec Engineer → Celery + Forensic Parser + Elasticsearch + Frontend
tags: [architecture, filevault, lnk, recovery, celery, mft, resident]
---

# Introduction

MFT resident `$DATA` streams (including deleted records) are vaulted by FileVault as malware-safe `*.dontrun` objects and do **not** re-enter YAML discovery (`lnk.yaml` matches `\.lnk$` only). This specification defines how resident `.lnk` blobs are detected after FileVault extract, content-hash deduped against already-parsed shortcuts, written under system `raw/recovered/lnk/`, and parsed with `lnk2es` so they appear in the `lnk` index with recovery / deleted flags.

**Companion:** [`spec-architecture-filevault.md`](spec-architecture-filevault.md), [`spec-architecture-windows-lnk-parser.md`](spec-architecture-windows-lnk-parser.md).

## 1. Purpose & Scope

**Purpose:** Recover resident LNK content into the normal LNK search pipeline without hanging MFT parse or FileVault extract, and without re-parsing duplicate shortcut bytes.

**In scope**

1. Post–FileVault resident upload candidate detection (basename and/or MS-SHLLINK magic).
2. Per-system content-hash dedupe (`sha256` of raw LNK bytes).
3. Write parseable evidence under `{system_raw}/recovered/lnk/`.
4. Async dispatch via `_dispatch_parser_task` → `lnk2es` / `process_parser_task`.
5. Document flags under `unmapped`: `content_sha256`, `recovered_from_mft_resident`, `recovery_source`, `IsDeleted` / `is_deleted` when known.
6. Backfill for already-vaulted resident LNKs without re-extracting `$MFT`.

**Out of scope**

- Non-resident / slack-space carving.
- Sync LNK parse inside `mft2es`, HTTP views, or the FileVault extract worker loop.
- Re-scanning FileVault `.dontrun` via the selective-parse UI.
- Live customer identifiers in fixtures (use `contoso` / `WS-01` / `alice` only).

## 2. Locked decisions

| ID | Decision | Choice |
|----|----------|--------|
| DEC-RLNK-001 | Trigger | After successful FileVault MFT resident upload when `filevault_enabled` |
| DEC-RLNK-002 | Candidate | Basename (strip `.dontrun`) matches `(?i)\.lnk$`, else magic `4C 00 00 00` |
| DEC-RLNK-003 | Dedup key | `sha256` hex of raw bytes, scoped per `system` via ES `unmapped.content_sha256` |
| DEC-RLNK-004 | Output path | `{raw}/recovered/lnk/{safe}__{entry}-{seq}__recovered.lnk` |
| DEC-RLNK-005 | Dispatch | `_dispatch_parser_task` with `parser: lnk2es` and `processed_file_id` |
| DEC-RLNK-006 | Flags | `unmapped.recovered_from_mft_resident=true`, `recovery_source="mft_resident"`; `IsDeleted`/`is_deleted` from MFT when resolvable |

## 3. Data flow

```
filevault_extract_mft_resident_task
  → create_filevault_file_from_local
  → collect LNK candidate FileVaultFile ids
  → filevault_recover_resident_lnk_task.delay(...)  # batch, chunked
       → hash known COMPLETED lnk2es paths if ES missing content_sha256
       → skip if unmapped.content_sha256 already exists for system
       → download vault bytes → write raw/recovered/lnk/*.lnk
       → _dispatch_parser_task(lnk2es)
            → LnkParser.parse → ES lnk (+ recovery flags)
```

## 4. Acceptance criteria

- **AC-RLNK-001:** FileVault extract never calls `LnkParser.parse` synchronously; recovery is a separate Celery task.
- **AC-RLNK-002:** Every indexed LNK doc includes `unmapped.content_sha256`.
- **AC-RLNK-003:** Same content hash for a system is not re-dispatched (skip).
- **AC-RLNK-004:** Recovered path under `recovered/lnk/` sets `recovered_from_mft_resident` and `recovery_source`.
- **AC-RLNK-005:** When MFT `reference_number` matches source MFT ref and `IsDeleted` is true, recovered doc sets deleted flags.
- **AC-RLNK-006:** Backfill task can process existing `FileVaultFile` (`source=mft`, available, LNK candidate) without re-running `fe-mft`.
- **AC-RLNK-007:** UI shows Recovered / Deleted MFT badges for recovered LNK hits.
- **AC-RLNK-008:** `./scripts/verify.sh` passes.

## 5. Non-goals / hang avoidance

| Do | Don't |
|----|--------|
| Batch/chunk Celery follow-on | Parse LNK in extract loop |
| `_dispatch_parser_task` + `processed_file_id` | Create `PARSING` without `.delay()` |
| Hash dedupe before write | Re-parse every resident LNK every scan |
| Reuse FileVault object bytes | Duplicate into legacy `VaultFile` |
