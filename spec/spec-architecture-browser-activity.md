---
title: Browser activity parser — Architecture and data contract
version: 1.0
date_created: 2026-09-14
last_updated: 2026-09-14
owner: Spec Engineer → Forensic Parser + OCSF + Elasticsearch + Frontend
tags: [architecture, forensic, browser-activity, chrome, firefox, safari, webcache, ocsf, parsers]
---

# Introduction

This contract defines v1 **Browser activity**: Parse of collected browser Artifacts into searchable Visits, Downloads, Typed searches, Cookies, Saved logins, Session tabs, and Media playbacks, plus acquisition paths so collection actually fetches those files.

Glossary: **Browser activity**, **Visit**, **Download**, **Typed search**, **Cookie**, **Saved login**, **Session tab**, **Media playback**, **Artifact**, **Parse**, **Host**, **Collection package** — see `CONTEXT.md`. OCSF class split: [ADR-0003](../docs/adr/0003-browser-activity-ocsf-classes.md).

**This specification is contracts only** for the Spec engineer phase. Implementers follow section 8.

## 1. Purpose & scope

### 1.1 In scope (v1)

1. One artifact area / ES index **`browser_activity`** with `unmapped.browser_engine` (`chromium` | `firefox` | `safari` | `webcache`).
2. Engines: Chromium History + Archived History (Chrome, Edge, Brave, Chromium, Opera, Vivaldi); Firefox `places.sqlite`; Safari `History.db`; legacy IE/Edge **WebCache** (`WebCacheV*.dat`). Also Chromium Cookies / Login Data / Media History / SNSS session files; Firefox `cookies.sqlite` / `logins.json` / `sessionstore.jsonlz4`; Safari `Cookies.binarycookies`.
3. Records: every Visit row (keep visit-type/qualifiers); every Download row (keep state); Typed searches = search-engine queries (not address-bar URLs); Cookies; Saved logins (username + origin only); Session tabs; Media playbacks.
4. All URL schemes.
5. Every Chromium/Firefox profile that has a DB; Safari and WebCache per OS user.
6. Collect DB + SQLite `-wal`/`-shm` (supporting files, like hive `.LOG`).
7. Acquisition paths on **windows_quick**, **windows_full_triage**, and **macos_quick**.
8. `actor.user.name` = OS account from the path; browser product + profile folder as separate `unmapped` fields.
9. Search UI formatter (see [`spec-design-browser-activity-ui.md`](spec-design-browser-activity-ui.md)).
10. Scanner YAML, `*2es` uploader, `OCSF_SCHEMA.md`, `ocsf_catalog.yaml`, sample JSON, `validate_browser_activity_ocsf.py`.

### 1.2 Out of scope (v1)

Bookmarks, cache bodies, favicons, decrypting OS-protected password/cookie blobs (`key4.db`, DPAPI, Keychain), Identity enrichment, Sigma detections, Linux acquisition profiles, incognito (not persisted), IE TypedURLs registry.

### 1.3 Locked product decisions

| Decision | Choice |
|----------|--------|
| Area / index | One `browser_activity` |
| OCSF | Visits, Typed searches, Cookies, Saved logins, Session tabs, Media playbacks → HTTP Activity 4002 Get; Downloads → File System Activity 1001 Create (ADR-0003) |
| Chromium products | Chrome, Edge, Brave, Chromium, Opera, Vivaldi |
| Profiles | Every profile directory with a History / places.sqlite |
| Visit filter | All rows; analysts filter on visit-type |
| Downloads | All states |
| URL schemes | All |
| Collection | Parse + paths on windows_quick, windows_full_triage, macos_quick |
| Sidecars | History + `-wal`/`-shm` as supporting files of one Parse |
| Surfaces | Collection, Parse, Elasticsearch, search UI |

## 2. Definitions

| Term | Definition |
|------|------------|
| **Browser activity** | Indexed Visits, Downloads, Typed searches, Cookies, Saved logins, Session tabs, and Media playbacks from browser Artifacts. |
| **Cookie** | Host/name/path cookie row. Plaintext values may be indexed; encrypted blobs are not. |
| **Saved login** | Password-manager origin + username. Passwords are never indexed. |
| **Session tab** | Tab URL from Chromium SNSS or Firefox sessionstore. |
| **Media playback** | Chromium Media History playback URL. |
| **Visit** | A URL load, including visit-type (typed, link, redirect, subframe, …). |
| **Download** | A file download recorded by the browser, including incomplete states. |
| **Typed search** | A search-engine query. Address-bar URLs are Visits with visit-type typed. |
| **browser_engine** | `chromium`, `firefox`, `safari`, or `webcache`. |
| **Supporting file** | `-wal`, `-shm`, or `-journal` sibling; not parsed standalone. |

## 3. Requirements

### 3.1 Discovery and pipeline

- **REQ-001**: Scanner YAML `scan_type: REGEX` MUST match basenames `History`, `Archived History`, `places.sqlite`, `History.db`, `WebCacheV` + digits + `.dat`, `Cookies`, `Login Data`, `Media History`, `Current Session` / `Last Session` / `Current Tabs` / `Last Tabs`, `Tabs_*` / `Session_*`, `cookies.sqlite`, `logins.json`, `sessionstore.jsonlz4` / `recovery.jsonlz4` / `previous.jsonlz4`, and `Cookies.binarycookies` (case-insensitive). It MUST NOT match `-wal`/`-shm`/`-journal` or `key4.db`.
- **REQ-002**: Registration keys, ES `INDEX_NAME`, catalog `artifact_type`, and document `type` MUST be **`browser_activity`**. YAML `parser` / `known_parsers` MAY use `browser_activity2es` (alias to the same area).
- **REQ-003**: Implementation MUST live under `backend/processor/parsers/browser_activity/` per `instructions/adding_new_parsers.md`.
- **REQ-004**: Public Parse seam `records_from_path(path) -> list[dict]` MUST emit OCSF records. Unknown/junk files MUST return `[]` without failing the task.
- **REQ-005**: Opening a SQLite DB MUST copy the DB plus sibling `-wal`/`-shm` into a temp dir and open the copy (so a locked original still yields a consistent snapshot when sidecars were collected).
- **REQ-006**: `is_supporting_browser_db_path` MUST be true for `-wal`/`-shm`/`-journal` basenames. Acquisition KPI rollup MUST treat those paths as not-applicable (same as hive `.LOG` files).
- **REQ-007**: Parser MUST skip a candidate `History` file whose SQLite schema is not Chromium (`urls`+`visits`) or Safari (`history_items`+`history_visits`).

### 3.2 Record emission

- **REQ-010**: Chromium: Visits from `visits`⋈`urls` (including subframe/redirect); Downloads from `downloads` (all `state` values); Typed searches from `keyword_search_terms`. Also parse `Archived History` with the same schema. Cookies from the Cookies SQLite (`cookies` table, including `Network/Cookies`); Saved logins from `Login Data` (`logins` table, omit `password_value`); Session tabs from SNSS `Current Session` / `Last Session` / `Tabs_*` / `Session_*`; Media playbacks from `Media History`.
- **REQ-011**: Firefox: Visits from `moz_historyvisits`⋈`moz_places`; Downloads from download annotations when present; Typed searches from `moz_inputhistory` where `input` is not a URL (`://` absent). Cookies from `moz_cookies`; Saved logins from `logins.json` (omit `encryptedPassword` / `encryptedUsername`); Session tabs from `sessionstore.jsonlz4` (JSON or `mozLz4a`).
- **REQ-012**: Safari: Visits from `history_visits`⋈`history_items`. Downloads/Typed searches only if those tables exist in `History.db`. Cookies from `Cookies.binarycookies`.
- **REQ-013**: WebCache: Visits from History containers; Downloads from download containers, via `pyesedb`. Typed searches only if a Search container exists. Unreadable ESE MUST yield `[]`, not task failure.
- **REQ-014**: Keep every URL scheme recorded in the DB.
- **REQ-015**: `actor.user.name` MUST be the OS account parsed from the evidence path (`/Users/alice/` or `/Users/alice/`-style Windows `Users\\alice\\`). Omit when unknown.
- **REQ-016**: `unmapped.browser_product` and `unmapped.browser_profile` MUST be derived from the path when possible (e.g. Chrome + `Default`).
- **REQ-017**: Download `unmapped.download_state` MUST be one of `in_progress`, `complete`, `cancelled`, `interrupted`, `unknown`.

### 3.3 OCSF and Elasticsearch

- **REQ-030**: Visit, Typed search, Cookie, Saved login, Session tab, and Media playback: `class_uid` 4002, `activity_id` 4 (Get), `type_uid` 400204, `category_uid` 4. URL in `http_request.url.url` (and hostname/path/scheme when parseable). Typed search also sets `unmapped.query`.
- **REQ-031**: Download: `class_uid` 1001, `activity_id` 1 (Create), `type_uid` 100101, `category_uid` 1. Target in `file.path` / `file.name`. Source URL in `unmapped.url` when known.
- **REQ-032**: `unmapped.record_kind` MUST be `visit`, `download`, `typed_search`, `cookie`, `saved_login`, `session_tab`, or `media_playback`. `unmapped.browser_engine` MUST be set.
- **REQ-033**: `time` is Unix milliseconds UTC. Chromium WebKit µs since 1601, Firefox µs since Unix epoch, Safari seconds since 2001-01-01, WebCache FILETIME.
- **REQ-034**: Uploader envelope: `@timestamp`, `type`=`browser_activity`, `case_name`, `system_name`.
- **REQ-035**: `metadata.version` `1.7.0`. Sample fixtures: placeholders only (`contoso`, `WS-01`, `alice`).
- **REQ-036**: Catalog + `validate_browser_activity_ocsf.py` (`--no-api` required).

### 3.4 Acquisition

- **REQ-040**: Add paths to `windows_quick`, `windows_full_triage`, and `macos_quick`.
- **REQ-041**: Windows Chromium User Data globs under `C:\Users\*\AppData\Local\` for Chrome, Edge, Brave, Chromium, Vivaldi (`*\History`, `*\Archived History`, `*\History-wal`, `*\History-shm`). Chrome/Edge MUST also collect Cookies (profile root and `Network\Cookies`), Login Data, Media History, and session files. Opera under Roaming `Opera Software\Opera Stable` and `Opera GX Stable` (History + sidecars, Default subfolder when used).
- **REQ-042**: Windows Firefox: `C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite` plus `-wal`/`-shm`, plus `cookies.sqlite`, `logins.json`, and `sessionstore.jsonlz4`.
- **REQ-043**: Windows WebCache: `C:\Users\*\AppData\Local\Microsoft\Windows\WebCache\WebCacheV*.dat`.
- **REQ-044**: macOS: Chrome/Edge/Brave/Chromium/Vivaldi/Opera under `~/Library/Application Support/.../*/History` (+ Archived History + sidecars); Chrome Cookies / Login Data / Media History / session files; Firefox `~/Library/Application Support/Firefox/Profiles/*/places.sqlite` (+ sidecars, cookies, logins, sessionstore); Safari `~/Library/Safari/History.db` (+ sidecars) and `~/Library/Cookies/Cookies.binarycookies`.
- **REQ-045**: Sidecar notes MUST say they are supporting files, not parsed standalone.

### 3.5 Security

- **SEC-001**: Parser MUST only read the assigned input file and its immediate sibling sidecars in that directory (temp copies allowed).
- **SEC-002**: Fixtures and specs MUST use placeholders (`contoso`, `WS-01`, `alice`).
- **SEC-003**: URLs are evidence; v1 MUST NOT redact them in the index.
- **SEC-004**: Parser MUST NEVER index password bytes (`password_value`, `encryptedPassword`) or encrypted cookie blobs (`encrypted_value`). Encrypted cookies MAY set `unmapped.value_encrypted`. Saved logins MAY set `unmapped.password_present`.

## 4. Public seams (TDD)

1. `records_from_path(path) -> list[dict]` — OCSF Visits / Downloads / Typed searches / Cookies / Saved logins / Session tabs / Media playbacks.
2. `is_supporting_browser_db_path(path) -> bool`.
3. Search formatter `formatSummary` for every `record_kind` value.

## 5. Acceptance criteria

- **AC-001**: Chromium History fixture with one typed Visit, one complete Download, and one keyword_search_terms row emits three records with the correct `record_kind` and OCSF classes.
- **AC-002**: Visit-type typed is `unmapped.visit_type` `typed`; the address-bar URL is not a Typed search.
- **AC-003**: A subframe Visit (transition auto_subframe) is still emitted.
- **AC-004**: Firefox `places.sqlite` fixture emits Visits; non-URL `moz_inputhistory` emits Typed search.
- **AC-005**: Safari `History.db` fixture emits Visits with Cocoa timestamps converted to Unix ms.
- **AC-006**: `History-wal` / `places.sqlite-shm` are supporting files; scanner regex does not match them.
- **AC-007**: Junk file named `History` emits `[]`.
- **AC-008**: OS user `alice` is taken from `.../Users/alice/AppData/Local/Google/Chrome/User Data/Default/History`.
- **AC-009**: Formatter summaries distinguish visit / download / typed_search / cookie / saved_login / session_tab / media_playback.
- **AC-010**: windows_quick, windows_full_triage, and macos_quick include at least one Chrome History path and sidecars; Windows profiles include WebCache; macos_quick includes Safari History.db. They also include Chrome Cookies, Firefox logins.json, and (macOS) Safari Cookies.binarycookies.
- **AC-011**: Chromium Cookies fixture with only `encrypted_value` emits `cookie` with `value_encrypted` and no cookie-value blob in JSON.
- **AC-012**: Chromium Login Data fixture emits `saved_login` with username and omits `password_value`.
- **AC-013**: Chromium Media History playback fixture emits `media_playback` with watch time.
- **AC-014**: Chromium SNSS `Current Session` with an embedded URL emits `session_tab`.

## 6. Handoff order

Forensic parser (YAML + `records_from_path` + WAL copy) → OCSF catalog/validate → Elasticsearch `browser_activity2es` → acquisition profiles + KPI aliases → Frontend formatter → Security (path bounds) → QA (`verify.sh`).
