# MpEngineDb container core

Offline collections (for example KAPE `WindowsDefender`) can include Microsoft Defender’s internal engine database `mpenginedb.db` and its WAL. Every page is RC4-encrypted, so ordinary SQLite tools cannot open it.

This document covers the container library that decrypts the file and replays a validated WAL into a temporary plaintext SQLite image. Routing, the hardened reader, and the first two tables are in [mpenginedb.md](mpenginedb.md). Search-row polish and the other tables ship in later tickets under #335.

## What this package does

- Reads DB and WAL bytes read-only and records SHA-256 before and after.
- Reads page size from plaintext header bytes 16–17 (value `1` means 65536).
- Tries keys from `known_keys.json`; accepts a key when page 1 decrypts to `SQLite format 3\0`.
- Passes already-plain SQLite through unchanged when there is no WAL to replay.
- Validates WAL salt and checksums over **encrypted** frame bytes, then decrypts and applies frames up to the last valid commit.
- Streams pages into a private `0600` temp file and deletes it afterwards.

## UNVERIFIED (carry forward from the lab brief)

These claims are documented for analysts but are **not** asserted by the container code:

- Exact Defender engine / Windows version matrix beyond the published key’s engine build id.
- Meaning of every column in tables reserved for later tickets.
- Behaviour of the `MpSqliteCodecDisable` registry value (plain SQLite is detected by magic only).
- Forensic meaning of an empty or wiped database.

## Related paths

- Implementation: `backend/processor/parsers/defender/mpenginedb/`
- Notices: `known_keys.json`, `THIRD_PARTY_NOTICES.md` (counsel item 6)
- Spec: GitHub #335 Spec v2
