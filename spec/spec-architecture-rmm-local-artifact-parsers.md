---
title: RMM Local Artifact Parsers — Splashtop First, Multi-Product Catalog
version: 1.0
date_created: 2026-07-14
last_updated: 2026-07-14
owner: Platform / Forensic Parser + OCSF + Elasticsearch + Security
tags: [architecture, data, schema, forensic, rmm, splashtop, anydesk, teamviewer, ocsf, parsers]
---

# Introduction

This specification defines how `file_processor` discovers, parses, normalizes, and indexes **local (on-disk) Remote Monitoring and Management (RMM) / remote-access artifacts** that are **not** Windows EVTX channel dumps as the primary source.

Threat actors routinely abuse legitimate RMM tools (AnyDesk, TeamViewer, Splashtop, ScreenConnect, Atera, MeshAgent, LogMeIn, RustDesk, Level, and others). Many commercial and open DFIR tools emphasize EVTX or install footprints; fewer systematically parse **application log files** such as Splashtop `FTCLog.txt` and `SPLog.txt`, which often contain session hostnames, display names, remote IPs, file-transfer paths, and chat evidence.

**Phase 1** delivers Splashtop local-file parsers using evidence already present in this repository. Later phases extend the same shared event model to other high-abuse RMMs.

## 1. Purpose & Scope

**Purpose:** Give analysts searchable, OCSF-aligned records of RMM **session lifecycle**, **file transfer**, and **chat/messaging** activity reconstructed from local application artifacts collected in case evidence trees.

**In scope:**

- Scanner YAML discovery patterns for RMM local logs/configs (path + filename REGEX)
- Vendor-specific text/log parsers under `backend/processor/parsers/`
- Shared **RMM activity** OCSF field contract and Elasticsearch index strategy
- Golden fixtures derived from real Splashtop evidence and published forensic research
- Phased product backlog for additional RMM vendors
- Correlation guidance with the existing EVTX pipeline when RMM EVTX channels are also collected

**Out of scope (v1 / Phase 1):**

- Primary reliance on Windows EVTX for Splashtop (channels such as `Splashtop-Splashtop Streamer-Remote Session/Operational` remain EVTX-pipeline responsibility when present)
- Network PCBAP / DNS hunting as a parser deliverable (document as hunt IOCs only)
- Decrypting Splashtop `SRAgent.sqlite3` / credential SQLite stores
- Cloud/tenancy audit APIs (e.g. ConnectWise Control server `Session.db` audit when not in the evidence tree)
- Mac/Linux RMM artifacts (Windows-first; multi-OS reserved for a later revision)
- UI redesign beyond indexing searchable fields already used by other artifact parsers
- Declaring legitimacy vs abuse (parsers MUST emit facts; detection/finding product is separate)

**Audience:** Forensic parser, OCSF mapping, Elasticsearch, Celery, Backend, Security, QA agents.

**Assumptions:**

- Evidence trees preserve original Windows path segments under case/system media roots (as with existing scanners)
- OCSF version **1.7.x** (`metadata.version`) consistent with [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md)
- Tenant scoping via `case_name` / `system_name` per pilot tenant isolation conventions
- Parser registration follows existing `*.yaml` scanner configs loaded by `load_scanners` / `scanner_discovery`
- User mention of “Terra” is treated as **ambiguous** (likely **TeamViewer** and/or **Atera**); both are in the catalog

## 2. Definitions

| Term | Definition |
|------|------------|
| **RMM** | Remote Monitoring and Management / legitimate remote-administration software often abused for unauthorized access (LOLBins-class “living off legitimate software”). |
| **Local artifact** | Files written by an RMM on the endpoint disk: plaintext logs, connection traces, chats, configs — **excluding** EVTX as the primary parse target of this spec. |
| **Streamer / agent host** | The machine under remote control (typical IR evidence host). |
| **Client / operator** | The remote party initiating the session (attacker or helpdesk). |
| **FTC** | Splashtop File Transfer Client/channel; source of `FTCLog.txt` and `[FTC]` / `[File]` lines in `SPLog.txt`. |
| **SPLog** | Splashtop primary operational log (`SPLog.txt`) covering auth, banner/public IP, FTC, chat. |
| **RMM activity event** | One normalized record emitted by an RMM parser (session start/end, file transfer, chat line, config fact). |
| **Vendor parser** | Product-specific parser module (e.g. `splashtop_splog`) that maps raw lines to the shared RMM contract. |
| **Discovery pattern** | Scanner YAML `pattern` REGEX matching basename (and optionally path hints) under evidence trees. |
| **Complementary EVTX** | Vendor-specific Windows Event Log channels that remain handled by the EVTX → OCSF pipeline when collected. |

## 3. Requirements, Constraints & Guidelines

### Product goals

- **REQ-RMM-001**: The system MUST parse Splashtop **local** logs (`SPLog.txt`, `FTCLog.txt`, optional chat transcripts) in Phase 1 before other vendors.
- **REQ-RMM-002**: Parsers MUST prefer structured extraction of IR-critical fields: event time, activity type, remote hostname, remote display name, remote IP, local path/filename for transfers, session/connection identifiers when present, and raw line for analyst verification.
- **REQ-RMM-003**: Presence of an RMM MUST NOT be labeled malicious by the parser; emission is factual activity only.
- **REQ-RMM-004**: Empty or truncated logs (e.g. zero-byte `FTCLog.txt`) MUST complete successfully with zero records and no task failure.
- **REQ-RMM-005**: Each vendor MUST use dedicated scanner YAML + parser registration; shared helpers MAY live in a common `rmm` package for timestamps and OCSF envelope construction.

### Discovery and paths

- **REQ-DIS-001**: Scanners MUST match by **filename** with optional path fragments tolerant of `Program Files`, `Program Files (x86)`, and user-profile relocation under evidence roots.
- **REQ-DIS-002**: Portable / non-default install paths MUST still match on canonical basenames (e.g. `SPLog.txt`, `connection_trace.txt`, `Connections_incoming.txt`) when content heuristics pass (Phase 1+: optional magic/header checks).
- **REQ-DIS-003**: Chat transcripts matching `Splashtop_Chat_YYYYMMDD_HHMM.txt` (and documented variants) MUST be discoverable via REGEX, not only under Desktop.

### Splashtop Phase 1 targets (normative)

| Artifact | Typical Windows path | Priority | Parse intent |
|----------|----------------------|----------|--------------|
| `SPLog.txt` | `%ProgramFiles(x86)%\Splashtop\Splashtop Remote\Server\log\SPLog.txt` | **P0** | Session accept (client hostname), display name, public IP banner, FTC upload/download, chat save events |
| `FTCLog.txt` | `%ProgramData%\Splashtop\Temp\log\FTCLog.txt` | **P0** | File path, size, direction (upload/download), remote user display name, remote IP, completion status |
| `Splashtop_Chat_*.txt` | User-chosen path (often Desktop); default name `Splashtop_Chat_YYYYMMDD_HHMM.txt` | **P1** | Chat join/leave and message lines |
| `agent_log.txt` | Same `Server\log\` directory as `SPLog.txt` | **P2** | Optional debug/connectivity; emit only high-value connection markers if confidently extractable |
| `svcinfo.txt` / `sysinfo.txt` | Same `Server\log\` | **Out** | MUST NOT be primary indexed sources (low forensic value) |
| Encrypted SQLite (`SRAgent.sqlite3`, credential DB) | `Server\db\`, `%ProgramData%\Splashtop\Splashtop Remote Server\Credential\` | **Out** | Document presence via discovery-only optional future enhancement |
| Splashtop EVTX channels | `Splashtop-Splashtop Streamer-Remote Session/Operational`, `...-Status/Operational` | **Complementary** | Handled by EVTX pipeline when collected; not this parser family |

Published `FTCLog.txt` line shape (research baseline):

```text
2022-09-01 11:42:14 C:\Users\lab\Desktop\mechant.7z 0.0 KB Upload Completed john doe (123.231.123.231)
```

Published / observed `SPLog.txt` patterns (implementers MUST regex-extract; year inferred from file mtime or adjacent lines when log uses `MonDD` without year):

```text
<1>Sep  1 11:40:53 [SM_04020]:[Auth-L] ok, client (mechant_host) can connect to AV server
<1>Sep  1 11:40:53 [SM_04020]:[CoreMgr] disp name john doe
<1>Sep  1 11:40:58 [AP_07144]:[Banner] Got client 1 public IP 123.231.123.231
<1>Sep  1 11:42:12 [SM_04020]:[FTC] UploadRequest, fileID[...], filePath[C:\Users\lab\Desktop\mechant.7z], ...
```

Some Splashtop builds omit the IP literal on banner lines. Parsers MUST tolerate missing IP fields. A synthetic Auth hostname for this case is `WS-01`.

### Multi-vendor catalog (phased)

| Phase | Product | Primary local artifacts | Key IR fields |
|-------|---------|-------------------------|---------------|
| **1** | Splashtop | `SPLog.txt`, `FTCLog.txt`, chat texts | Hostname, display name, IP, file path, chat |
| **2** | AnyDesk | `%AppData%\Roaming\AnyDesk\` and `%ProgramData%\AnyDesk\` → `ad.trace`, `ad_svc.trace`, `connection_trace.txt`, `file_transfer_trace.txt`, `chat\*.txt`, `*.conf` | AnyDesk ID, IP, connection accept mode, file transfer, chat |
| **2** | TeamViewer | `TeamViewerNN_Logfile.log`, `Connections_incoming.txt` under install or portable AppData | TV ID, hostname, session start/end, participant roles |
| **3** | Atera | `Packages\AgentPackageRunCommandInteractive\log.txt`; FileExplorer package cmdline evidence when present as text | Interactive remote commands; file download/upload intent |
| **3** | ScreenConnect / ConnectWise Control | Client `user.config`, Application EVTX (complementary), `Documents\ConnectWiseControl\Files|Temp`; server `Session.db` **only if** present in evidence | Session connect; inbound transfer dirs; limited client file-name logging |
| **3** | LogMeIn | `%ProgramData%\LogMeIn\` → `LogMeIn.log` / `LMIYYYYMMDD.log` | Connection and file-transfer metadata |
| **3** | RustDesk | `%AppData%\rustdesk\log\rustdesk_rCURRENT.log`; service profile `RustDesk_rCurrent.log` | Peer IP, session accept; clipboard/file CM logs |
| **3** | MeshAgent / MeshCentral | `*.msh` config (MeshName, MeshID, ServerID, C2 URL); agent install path (often renamed) | C2/server identity; presence |
| **3** | Level (Level.io) | `C:\Program Files\Level\level.log` | Terminal/remote-control session markers |
| **Research backlog** | NetSupport Manager, QuickAssist, Remote Utilities, Ngrok (tunnel assist) | Per LOLRMM / Intel 471 / Synacktiv / JPCERT | Extend catalog when fixtures available |

- **REQ-CAT-001**: Phase 2+ products MUST reuse the shared RMM OCSF envelope (`unmapped.rmm_product`, activity taxonomy below).
- **REQ-CAT-002**: Products with weak client-side file-transfer logging (notably ScreenConnect guest) MUST document limitations in `OCSF_SCHEMA.md` for that vendor — parsers MUST NOT invent transfer filenames.
- **GUD-CAT-001**: Prefer Synacktiv *Legitimate RATs*, Medium Splashtop IR deep-dive, Intel 471 RMM misuse report, JPCERT human-operated ransomware tool study, and LOLRMM/KAPE targets as secondary references when reversing new formats.

### Shared activity taxonomy

Every RMM activity event MUST set `unmapped.rmm_activity` to one of:

| `rmm_activity` | Meaning |
|----------------|---------|
| `session_start` | Remote session accepted / connected |
| `session_end` | Session terminated / disconnected |
| `session_attempt` | Incoming attempt not fully accepted (when distinguishable) |
| `file_transfer` | File upload or download via RMM channel |
| `chat` | Chat join/leave/message/save |
| `command` | Interactive remote shell/command (Atera and similar) |
| `config` | Configuration/identity fact (AnyDesk ID, Mesh C2 URL) |
| `install` | Installation/service creation fact from local text (rare; prefer EVTX 7045) |
| `other` | Parsed but unclassified high-signal line |

### OCSF mapping

- **REQ-OCSF-001**: Session connect/disconnect events SHOULD map to OCSF **RDP Activity** class conceptually as remote interactive access — use `class_uid` **4005** (RDP Activity) with `unmapped.is_rmm=true` and `unmapped.rmm_product`, **or** document an explicit decision to use class **1008** (Event Log Activity) / **1001** (File Activity) if schema reviewers reject 4005 for non-RDP protocols. **DEC-RMM-001 (default for v1):** use **4005** for session lifecycle (analyst dashboard already keys on remote-session style fields); use **1001 File Activity** for file transfers; use **1008** only for residual/debug lines that must still be searchable.
- **REQ-OCSF-002**: File transfers MUST populate `file.path` / `file.name` when known; direction in `unmapped.transfer_direction` (`upload` \| `download` \| `unknown`) relative to the **evidence host** (streamer/agent).
- **REQ-OCSF-003**: Remote operator identity MUST populate `actor.user.name` or `src_endpoint` as follows: display name / username → `actor.user.name` when present; client hostname → `src_endpoint.hostname`; client IP → `src_endpoint.ip`.
- **REQ-OCSF-004**: Every document MUST include `metadata.product.name` (e.g. `Splashtop`), `metadata.log_provider` (artifact basename), `case_name`, `system_name`, and `unmapped.raw` (source line or structured excerpt ≤ configured max length).
- **REQ-OCSF-005**: Timestamps without year (Splashtop `MonDD HH:MM:SS`) MUST resolve using file last-modified year and monotonicity heuristics; unresolved times MUST set `time` from file mtime and flag `unmapped.time_inferred=true`.
- **CON-OCSF-001**: MUST NOT dynamically explode arbitrary log keys onto the Elasticsearch root mapping.

### Indexing and idempotency

- **REQ-IDX-001**: RMM documents MUST index into a dedicated alias (recommended: `rmm` → physical `rmm-v1`) **or** a shared non-EVTX artifact index already used by text parsers — implementers MUST choose one approach and document it in vendor `OCSF_SCHEMA.md`. Prefer dedicated `rmm` alias for query clarity.
- **REQ-IDX-002**: Document IDs MUST be deterministic: hash of `(case_name, system_name, source_path, rmm_activity, event_time, stable_payload_fingerprint)`.
- **REQ-IDX-003**: Re-parsing the same file MUST upsert/idempotent-overwrite without duplicate explosion.

### Security

- **SEC-RMM-001**: Parsers MUST treat log content as untrusted; no shellout based on log fields.
- **SEC-RMM-002**: Path handling MUST use existing BaseParser / workspace confinement patterns; no writes outside designated output.
- **SEC-RMM-003**: Chat and command logs may contain secrets (passwords pasted in chat); indexed `unmapped.raw` SHOULD honor a max length and MUST NOT create separate secrets-store — follow org evidence-retention policy (document only).

### Implementation patterns

- **PAT-RMM-001**: Follow scanner YAML shape of `defender/mplog/mplog.yaml` and `PowerShell/ConsoleHistory/console_history.yaml` (`scan_type: REGEX`, `parser`, `artifact_type`, ES field list).
- **PAT-RMM-002**: Suggested layout: `backend/processor/parsers/rmm/splashtop/` (`splog.py`, `ftclog.py`, `chat.py`, `*.yaml`, `OCSF_SCHEMA.md`, `fixtures/`).
- **PAT-RMM-003**: High-volume debug noise in `SPLog.txt` MUST be filtered; only taxonomy-matched lines emit documents (warn/metric on skip counts).
- **GUD-RMM-001**: Correlate Splashtop FTC timestamps with MFT/USN and Defender MPLogs when hunting payload drops — correlation is analyst/search guidance, not hard join in v1.

## 4. Interfaces & Data Contracts

### Scanner YAML (Phase 1 examples)

```yaml
# splashtop_splog.yaml (illustrative)
name: Splashtop SPLog
description: Splashtop Remote Server operational log (sessions, FTC, chat)
scan_type: REGEX
pattern: (?i)(^|[/\\])SPLog\.txt$
file_type: SPLASHTOP_SPLOG
parser: splashtop_splog
parser_params: '{input_file} {output_file}'
artifact_type: rmm_splashtop_splog
```

```yaml
# splashtop_ftclog.yaml (illustrative)
name: Splashtop FTCLog
description: Splashtop file transfer log
scan_type: REGEX
pattern: (?i)(^|[/\\])FTCLog\.txt$
file_type: SPLASHTOP_FTCLOG
parser: splashtop_ftclog
parser_params: '{input_file} {output_file}'
artifact_type: rmm_splashtop_ftclog
```

```yaml
# splashtop_chat.yaml (illustrative)
name: Splashtop Chat Transcript
description: User-saved Splashtop chat transcript
scan_type: REGEX
pattern: (?i)Splashtop_Chat_\d{8}_\d{4}\.txt$
file_type: SPLASHTOP_CHAT
parser: splashtop_chat
parser_params: '{input_file} {output_file}'
artifact_type: rmm_splashtop_chat
```

### Normalized document shape (logical JSON)

```json
{
  "class_uid": 4005,
  "category_uid": 4,
  "activity_id": 1,
  "type_uid": 400501,
  "time": 1730998932023,
  "metadata": {
    "version": "1.7.0",
    "product": { "name": "Splashtop" },
    "log_provider": "SPLog.txt",
    "log_name": "rmm"
  },
  "actor": { "user": { "name": "john doe" } },
  "src_endpoint": { "hostname": "WS-01", "ip": "123.231.123.231" },
  "file": { "path": "C:\\Users\\lab\\Desktop\\mechant.7z", "name": "mechant.7z" },
  "case_name": "example-case",
  "system_name": "example-system",
  "unmapped": {
    "is_rmm": true,
    "rmm_product": "splashtop",
    "rmm_activity": "session_start",
    "transfer_direction": null,
    "time_inferred": false,
    "source_path": ".../Server/log/SPLog.txt",
    "raw": "<1>Nov07 13:22:12.023 SM_05452[Auth] ok, client (WS-01) can connect to AV server"
  }
}
```

### Elasticsearch mapping requirements (summary)

| Field | Type | Notes |
|-------|------|-------|
| `time` | `date` | Epoch ms |
| `class_uid` / `type_uid` / `activity_id` | numeric/keyword per project convention | Align with EVTX index practices |
| `actor.user.name` | text + keyword | Remote display name / user |
| `src_endpoint.hostname` | keyword | Remote client hostname |
| `src_endpoint.ip` | `ip` | When parseable |
| `file.path` / `file.name` | keyword | Transfers |
| `unmapped.rmm_product` | keyword | `splashtop`, `anydesk`, … |
| `unmapped.rmm_activity` | keyword | Taxonomy enum |
| `case_name` / `system_name` | keyword | Tenant / system scope |

### Handoff interfaces (agent routing)

| Concern | Owner skill / path |
|---------|-------------------|
| Scanner + parser + fixtures | Forensic parser → `backend/processor/parsers/rmm/` |
| OCSF class choice / validation scripts | OCSF mapping |
| Index template / alias | Elasticsearch |
| Task wiring / progress | Celery workflow (existing parse dispatch) |
| Authz on search APIs | Backend + Security |
| Tests / verify.sh | QA |

## 5. Acceptance Criteria

- **AC-001**: Given evidence containing Splashtop `SPLog.txt` with Auth lines `ok, client (HOSTNAME) can connect`, When the Splashtop SPLog parser runs, Then ≥1 `session_start` documents exist with `src_endpoint.hostname=HOSTNAME` and `unmapped.rmm_product=splashtop`.
- **AC-002**: Given research-shaped or fixture `FTCLog.txt` with upload completed lines including IP, When FTCLog parser runs, Then a `file_transfer` document includes `file.path`, `actor.user.name` or display name field, `src_endpoint.ip`, and `unmapped.transfer_direction=upload` or `download` as encoded.
- **AC-003**: Given zero-byte `FTCLog.txt`, When parser runs, Then task status is success and zero documents are indexed.
- **AC-004**: Given `SPLog.txt` banner lines without a trailing IP literal, When parser runs, Then session events still emit; missing IP MUST NOT fail the parse.
- **AC-005**: Given a `Splashtop_Chat_YYYYMMDD_HHMM.txt` fixture, When chat parser runs, Then message/join/leave lines are searchable under `rmm_activity=chat`.
- **AC-006**: Given re-parse of the same input file, When indexing completes twice, Then document IDs collide (idempotent) and hit count does not double.
- **AC-007**: Given non-Splashtop text files named similarly but failing content heuristics (Phase 1 if implemented), When discovery runs, Then false-positive indexing rate is documented and ≤ agreed threshold in tests.
- **AC-008**: Phase 2 — Given AnyDesk `connection_trace.txt` + `ad.trace` fixtures, When parsers run, Then session and optional file-transfer events index with `rmm_product=anydesk`.
- **AC-009**: Phase 2 — Given TeamViewer `Connections_incoming.txt` fixture, When parser runs, Then one document per connection row with remote TV ID and hostname.
- **AC-010**: Security — Given a malicious path string inside a log line, When parser runs, Then no filesystem traversal or subprocess occurs; field is treated as opaque string data.

## 6. Test Automation Strategy

- **Test Levels**: Unit (line regex / datetime inference), Integration (parser → JSON/NDJSON → optional ES test harness), Fixture regression (synthetic Splashtop lines and synthetic Synacktiv examples).
- **Frameworks**: pytest / Django test patterns already used under `backend/processor/`.
- **Test Data Management**: Store redacted fixtures under `parsers/rmm/**/fixtures/`; do not commit unrelated full media trees. Prefer extracting minimal line subsets from live evidence.
- **CI/CD Integration**: Parser unit tests run in existing backend test job; `./scripts/verify.sh` remains the merge gate.
- **Coverage Requirements**: Phase 1 MUST cover all P0 regex families and empty-file path; Phase 2 vendors require at least one golden file each before merge.
- **Performance Testing**: `SPLog.txt` ≈400KB+ MUST parse in bounded memory (line streaming); no full-file regex on multi-MB logs without streaming.

## 7. Rationale & Context

RMM abuse is a dominant post-compromise and initial-access pattern (Intel 471 RMM misuse analysis; recurring AnyDesk/TeamViewer/ScreenConnect/Splashtop/Atera mentions in ransomware and IAB markets). EVTX channels for Splashtop are valuable when collected, but triage packs and some acquisition profiles **already retain** application logs such as `SPLog.txt` / `FTCLog.txt` without corresponding EVTX. Few platforms systematically parse these local logs; filling that gap improves reconstruction of **who connected**, **from where**, and **what files moved**.

A shared RMM envelope avoids one-off schemas per vendor while still allowing product-specific regex modules. Phasing Splashtop first leverages in-repo evidence and high signal-to-noise FT/session fields documented by Synacktiv and public IR write-ups.

## 8. Dependencies & External Integrations

### External Systems

- **EXT-001**: Elasticsearch — bulk index and search for RMM documents.
- **EXT-002**: Existing evidence storage / media paths — read-only input to parsers.

### Third-Party Services

- None required for parsing (offline).

### Infrastructure Dependencies

- **INF-001**: Celery parse workers that already dispatch scanner-matched files.
- **INF-002**: Redis/broker as used by the processing pipeline.

### Data Dependencies

- **DAT-001**: Forensic evidence trees containing RMM install/log directories.
- **DAT-002**: Optional complementary EVTX files for the same host (correlation by time, not hard dependency).

### Technology Platform Dependencies

- **PLT-001**: Python parser runtime consistent with existing `BaseParser` subclasses.
- **PLT-002**: OCSF 1.7.x field conventions already used by EVTX/MPLog parsers.

### Compliance Dependencies

- **COM-001**: Evidence handling / retention policies for chat and command content (may include sensitive data).

## 9. Examples & Edge Cases

### Example — Splashtop session start (observed)

```text
<1>Nov07 13:22:12.023 SM_05452[Auth] ok, client (WS-01) can connect to AV server
```

Expected: `rmm_activity=session_start`, `src_endpoint.hostname=WS-01`, `unmapped.rmm_product=splashtop`.

### Example — Splashtop file transfer (research)

```text
2022-09-01 11:42:14 C:\Users\lab\Desktop\mechant.7z 0.0 KB Upload Completed john doe (123.231.123.231)
```

Expected: `class_uid=1001`, `rmm_activity=file_transfer`, `file.name=mechant.7z`, `src_endpoint.ip=123.231.123.231`.

### Example — Empty FTCLog

Zero-byte file → success, zero hits.

### Edge cases

| Case | Required behavior |
|------|-------------------|
| Log clock without year | Infer year; set `time_inferred` when needed |
| Banner IP missing | Emit session without `src_endpoint.ip` |
| Portable AnyDesk (AppData only) | Discover user-profile traces without ProgramData |
| Renamed MeshAgent folders | Prefer `*.msh` content markers over path |
| ScreenConnect outbound exfil | Do not fabricate filenames; emit config/`SendFilesDirectory` facts only when present |
| Atera base64 FileExplorer argv in process logs | Prefer EVTX/cmdline artifacts; package `log.txt` for interactive commands |

## 10. Validation Criteria

Compliance with this specification requires:

1. Phase 1 Splashtop P0 scanners + parsers merged with AC-001–AC-006 satisfied.
2. Vendor `OCSF_SCHEMA.md` documenting DEC-RMM-001 mapping and field tables.
3. Golden fixtures for SPLog session hostname extraction (minimum: `WS-01` style Auth line).
4. Idempotent re-ingest demonstrated in tests.
5. Explicit backlog tickets/checklist for Phase 2 (AnyDesk, TeamViewer) and Phase 3 vendors.
6. Security review of path/untrusted input handling per `secops.mdc` before feature complete.
7. `./scripts/verify.sh` green for the implementing PR.

## 11. Related Specifications / Further Reading

### Internal

- [`spec/README.md`](README.md)
- [`spec-architecture-evtx-production-pipeline.md`](spec-architecture-evtx-production-pipeline.md) — complementary EVTX channels
- [`spec-process-sdd-pipeline.md`](spec-process-sdd-pipeline.md) — SDD gates
- [`docs/ai-agents.md`](../docs/ai-agents.md) — parser / OCSF / ES handoffs
- Example scanners: [`backend/processor/parsers/defender/mplog/mplog.yaml`](../backend/processor/parsers/defender/mplog/mplog.yaml), [`backend/processor/parsers/PowerShell/ConsoleHistory/console_history.yaml`](../backend/processor/parsers/PowerShell/ConsoleHistory/console_history.yaml)

### External (authoritative research used for this catalog)

- [Deep Dive Forensic Analysis: Splashtop in Incident Response (Medium / seiferboado101)](https://medium.com/@seiferboado101/deep-dive-forensic-analysis-splashtop-in-incident-response-b702eb09a728)
- [Understanding and threat hunting for RMM software misuse (Intel 471)](https://www.intel471.com/blog/understanding-and-threat-hunting-for-rmm-software-misuse)
- [Legitimate RATs: a comprehensive forensic analysis of the usual suspects (Synacktiv)](https://synacktiv.com/publications/legitimate-rats-a-comprehensive-forensic-analysis-of-the-usual-suspects)
- [Analysis on legit tools abused in human operated ransomware (JPCERT/JSAC 2023)](https://jsac.jpcert.or.jp/archive/2023/pdf/JSAC2023_1_1_yamashige-nakatani-tanaka_en.pdf)
- [LOLRMM project (MagicSword)](https://github.com/magicsword-io/LOLRMM)
- KAPE targets: AnyDesk / ScreenConnect under [EricZimmerman/KapeFiles](https://github.com/EricZimmerman/KapeFiles)
- [RustDesk Windows forensics (Medium)](https://medium.com/@chaoskist/deep-dive-into-rustdesk-rmm-investigation-forensics-on-windows-6d8ba816a11e)
- [Level.io forensic artifacts (dfirtnt)](https://dfirtnt.wordpress.com/2023/09/05/rmm-level-io-forensic-artifacts-and-evidence/)
- [ScreenConnect client-side evidence (dfirtnt)](https://dfirtnt.wordpress.com/2023/07/14/rmm-screenconnect-client-side-evidence/)
