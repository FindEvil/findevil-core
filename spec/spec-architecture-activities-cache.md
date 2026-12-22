---
title: Activities cache parser — Architecture and data contract
version: 1.0
date_created: 2026-09-14
last_updated: 2026-09-14
owner: Spec Engineer → Forensic Parser + OCSF + Elasticsearch + Frontend
tags: [architecture, forensic, activities-cache, windows-timeline, sqlite, ocsf, parsers]
---

# Introduction

This contract defines v1 **Activities cache**: Parse of collected `ActivitiesCache.db` Artifacts (Connected Devices Platform / former Windows Timeline) into searchable records, plus acquisition paths so collection fetches those files.

Glossary: **Activities cache**, **On-host**, **Artifact**, **Parse**, **Host**, **Collection package** — see `CONTEXT.md`. OCSF class split: [ADR-0005](../docs/adr/0005-activities-cache-ocsf-classes.md). Clipboard plaintext: [ADR-0004](../docs/adr/0004-activities-cache-clipboard-plaintext.md).

**This specification is contracts only** for the Spec engineer phase. Implementers follow section 6.

## 1. Purpose & scope

### 1.1 In scope (v1)

1. One artifact area / ES index **`activities_cache`**.
2. SQLite `ActivitiesCache.db` from Windows 10 and Windows 11 schema variants (1803 through 11 23H2+). Missing columns MUST NOT fail Parse.
3. One record family with `unmapped.record_kind`: `app_engagement`, `content_opened`, `clipboard`, `other`.
4. Rows from the current Activity table and from ActivityOperation (deletes, updates, sync ops).
5. On-host vs synced (another device on the same account).
6. `actor.user.name` = OS account from the evidence path (`Users\alice\...`). Cloud/AAD account in the DB is not the CaseUser.
7. Clipboard plaintext is indexed (ADR-0004).
8. Collect DB + SQLite `-wal`/`-shm` as supporting files on **windows_quick** and **windows_full_triage**.
9. Search UI formatter and identity timeline (CaseUser from profile path).
10. Scanner YAML, `*2es` uploader, `OCSF_SCHEMA.md`, `ocsf_catalog.yaml`, sample JSON, `validate_activities_cache_ocsf.py`.

### 1.2 Out of scope (v1)

Sigma detections, incident-timeline-only work beyond the existing index allowlist, Linux/macOS collection, decrypting anything beyond UTF-8 JSON/text in Payload / ClipboardPayload, using the Microsoft/AAD account as CaseUser.

### 1.3 Locked product decisions

| Decision | Choice |
|----------|--------|
| Area / index | One `activities_cache` |
| Family | One Activities cache family with a kind |
| OCSF | App engagement, clipboard, other → Process Activity 1007 Launch; content opened → File System Activity 1001 Read (ADR-0005) |
| OS | Win10 and Win11 schema variants |
| Collection | windows_quick and windows_full_triage |
| Sidecars | DB + `-wal`/`-shm`; Parse the `.db` only |
| Synced rows | Index them; flag not on-host |
| CaseUser | Profile path |
| Clipboard | Plaintext in search |
| Surfaces | Collection, Parse, Elasticsearch, search UI, identity timeline |

## 2. Definitions

| Term | Definition |
|------|------------|
| **Activities cache** | Indexed records from a collected ActivitiesCache.db Artifact. |
| **On-host** | Origin device is this Host (majority `PlatformDeviceId` in the DB, or `IsLocalOnly` = 1). |
| **Synced** | Origin device is not this Host. |
| **record_kind** | `app_engagement`, `content_opened`, `clipboard`, or `other`. |
| **Supporting file** | `-wal`, `-shm`, or `-journal` sibling; not parsed standalone. |

## 3. Requirements

### 3.1 Discovery and pipeline

- **REQ-001**: Scanner YAML `scan_type: REGEX` MUST match basename `ActivitiesCache.db` (case-insensitive). It MUST NOT match `-wal`/`-shm`/`-journal`.
- **REQ-002**: Registration keys, ES `INDEX_NAME`, catalog `artifact_type`, and document `type` MUST be **`activities_cache`**. YAML `parser` / `known_parsers` MAY use `activities_cache2es` (alias to the same area).
- **REQ-003**: Implementation MUST live under `backend/processor/parsers/activities_cache/` per `instructions/adding_new_parsers.md`.
- **REQ-004**: Public Parse seam `records_from_path(path) -> list[dict]` MUST emit OCSF records. Unknown/junk files MUST return `[]` without failing the task.
- **REQ-005**: Opening the SQLite DB MUST copy the DB plus sibling `-wal`/`-shm`/`-journal` into a temp dir and open the copy.
- **REQ-006**: `is_supporting_browser_db_path` (existing helper: any `-wal`/`-shm`/`-journal` basename) MUST treat Activities cache sidecars as not-applicable for acquisition KPI rollup.

### 3.2 Record emission

- **REQ-010**: Emit one record per Activity row and one per ActivityOperation row when that table exists. Skip index-only tables (`Metadata`, `ManualSequence`, `ActivityAssetCache`).
- **REQ-011**: Join `Activity_PackageId` when present; prefer a `windows_win32` / executable `PackageName` for `process.name`.
- **REQ-012**: Parse `AppId` JSON (array of `{application, platform}`) and `Payload` / `ClipboardPayload` as UTF-8 JSON when possible. Keep raw text when JSON fails.
- **REQ-013**: `record_kind` MUST be:
  - `clipboard` when ActivityType is a clipboard type (10, 11, 12, 16) or ClipboardPayload is non-empty;
  - else `content_opened` when Payload/contentUri looks like a file path or `file://` URI;
  - else `app_engagement` when ActivityType is 5 or 6, or Payload type is UserEngaged / UserActivity without a file;
  - else `other`.
- **REQ-014**: `unmapped.on_host` MUST be true when `IsLocalOnly` is 1, or when `PlatformDeviceId` is empty or equals the most common `PlatformDeviceId` in that database. Otherwise false (synced).
- **REQ-015**: `actor.user.name` MUST be the OS account parsed from the evidence path (`Users\alice\`). Omit when unknown.
- **REQ-016**: `time` is Unix milliseconds UTC from `StartTime`, else `LastModifiedTime` / `LastModifiedOnClient`. SQLite seconds MUST be multiplied by 1000; values already in ms MUST NOT be multiplied again.
- **REQ-017**: Clipboard plaintext MUST be stored in `unmapped.clipboard_text` when present (ADR-0004).
- **REQ-018**: `unmapped.source_table` MUST be `activity` or `activity_operation`. Operation rows MUST set `unmapped.operation_type` when the column exists.

### 3.3 OCSF and Elasticsearch

- **REQ-030**: `app_engagement`, `clipboard`, and `other`: `class_uid` 1007, `activity_id` 1 (Launch), `type_uid` 100701, `category_uid` 1. `process.name` from executable / package / AppId.
- **REQ-031**: `content_opened`: `class_uid` 1001, `activity_id` 2 (Read), `type_uid` 100102, `category_uid` 1. Target in `file.path` / `file.name`.
- **REQ-032**: `unmapped.record_kind` and `unmapped.on_host` MUST be set on every record.
- **REQ-033**: Uploader envelope: `@timestamp`, `type`=`activities_cache`, `case_name`, `system_name`.
- **REQ-034**: `metadata.version` `1.7.0`. Sample fixtures: placeholders only (`contoso`, `WS-01`, `alice`).
- **REQ-035**: Catalog + `validate_activities_cache_ocsf.py` (`--no-api` required).

### 3.4 Acquisition

- **REQ-040**: Add paths to `windows_quick` and `windows_full_triage` (not macos_quick).
- **REQ-041**: `C:\Users\*\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db` plus `-wal` and `-shm`.
- **REQ-042**: Sidecar notes MUST say they are supporting files, not parsed standalone.

### 3.5 Identity and UI

- **REQ-050**: After a successful Parse, identity sync MUST run (same as console_history).
- **REQ-051**: `USER_BEARING_INDICES` MUST include `activities_cache`.
- **REQ-052**: Search formatter + `artifacts.tsx` + identity `eventSummary` MUST distinguish kinds. Identity timeline MUST show these rows for the CaseUser from the profile path.

### 3.6 Security

- **SEC-001**: Parser MUST only read the assigned input file and its immediate sibling sidecars (temp copies allowed).
- **SEC-002**: Fixtures and specs MUST use placeholders (`contoso`, `WS-01`, `alice`).
- **SEC-003**: Clipboard plaintext is evidence; v1 MUST index it (ADR-0004). Access stays Organization-scoped.

## 4. Public seams (TDD)

1. `records_from_path(path) -> list[dict]` — OCSF Activities cache records.
2. `classify_record_kind(...)` — kind from ActivityType + payload.
3. Search formatter `formatSummary` for every `record_kind` value.

## 5. Acceptance criteria

- **AC-001**: Fixture with one UserEngaged Activity (type 6) emits `app_engagement` / class 1007 with `process.name` from AppId.
- **AC-002**: Fixture with a `file://` contentUri emits `content_opened` / class 1001 with `file.path`.
- **AC-003**: Fixture with ClipboardPayload text emits `clipboard` and `unmapped.clipboard_text` equal to that text.
- **AC-004**: ActivityOperation delete row is emitted with `source_table` `activity_operation`.
- **AC-005**: Two PlatformDeviceId values: majority is on-host; the other is `on_host` false.
- **AC-006**: Path `.../Users/alice/AppData/Local/ConnectedDevicesPlatform/L.alice/ActivitiesCache.db` sets `actor.user.name` to `alice`.
- **AC-007**: `ActivitiesCache.db-wal` is a supporting file; scanner regex does not match it.
- **AC-008**: Junk file named `ActivitiesCache.db` emits `[]`.
- **AC-009**: Schema without `ClipboardPayload` still parses Activity type 5/6.
- **AC-010**: windows_quick and windows_full_triage include the DB and both sidecars.

## 6. Handoff order

Forensic parser (YAML + `records_from_path` + WAL copy) → OCSF catalog/validate → Elasticsearch `activities_cache2es` → acquisition profiles + KPI aliases + identity indices → Frontend formatter + identity summary → Security (path bounds) → QA (`verify.sh`).
