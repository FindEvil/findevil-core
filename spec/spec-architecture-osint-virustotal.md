---
title: OSINT VirusTotal + 4104 Identify-Before-Decode
version: 1.0
date_created: 2026-07-29
last_updated: 2026-07-29
owner: Spec engineer → Backend → Frontend → Security → QA
tags: [architecture, osint, virustotal, investigation, filevault]
---

# Introduction

Org-scoped VirusTotal API keys enable Investigation Assistant hash lookups for full
PowerShell ScriptBlock scripts recovered into FileVault. For Event 4104 evidence,
triage MUST resolve ScriptBlockId → FileVault SHA256 → VirusTotal **before** peeling
incidental Base64 substrings inside the script body.

# 1. Requirements

- **REQ-OSINT-001**: Organizations MAY store one VirusTotal API key (Fernet-encrypted).
- **REQ-OSINT-002**: GET integration status MUST NOT return the raw API key.
- **REQ-OSINT-003**: Agent tool `lookup_virustotal_hash` MAY call VT only with the org key;
  fail closed with `virustotal_not_configured` when unset.
- **REQ-OSINT-004**: v1 supports **hash lookup only** (no uploading customer file bytes).
- **REQ-OSINT-005**: For 4104 / ScriptBlock evidence, seed/malware paths MUST attempt
  FileVault ScriptBlock lookup + VT before seeded incidental Base64 decode.
- **REQ-OSINT-006**: When VT returns a meaningful known-tool name, triage MUST package a
  tooling-present lead and MUST NOT seed-decode incidental blobs from that script.
- **REQ-OSINT-007**: Arbitrary web browse / unauthenticated outbound IOC fishing remains forbidden;
  only the allowlisted VT hash tool is permitted when the org key is configured.

# 2. Agent tools

| Tool | Purpose |
|------|---------|
| `lookup_filevault_by_script_block` | Org-scoped FileVault metadata by `metadata.script_block_id` (+ optional system/host) |
| `lookup_virustotal_hash` | Compact VT file report for a SHA256 using org key |

# 3. Acceptance criteria

- **AC-OSINT-001**: Settings UI shows OSINT → VirusTotal; save/test/delete work without leaking secrets.
- **AC-OSINT-002**: Seed path skips incidental decode when VT names known tooling.
- **AC-OSINT-003**: Unknown hash / VT 404 still allows decode path.
- **AC-OSINT-004**: Playbooks allowlist the new tools; safety policy mentions allowlisted VT only.
