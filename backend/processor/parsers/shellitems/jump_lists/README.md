# Jump Lists Parser

Parser for Windows Jump Lists (`*.automaticDestinations-ms` and
`*.customDestinations-ms`) that emit searchable `jumplist` documents.

## Status

- **Custom destinations** (`*.customDestinations-ms`): implemented (ticket #376).
- **Automatic destinations** (`*.automaticDestinations-ms`): implemented
  (ticket #377) — OLE CFB via `olefile`, DestList v1 / v2 / v3 / v4, embedded LNK join.
- **AppID → application name table**: implemented (ticket #379) — static lookup in
  `app_ids.py`; unknown AppIDs leave `app_name` null.

## AppID table

`app_ids.py` holds a static AppID → application name map used for both automatic
and custom destinations. Unknown AppIDs keep `app_id` and leave `app_name` null.
Lookup is case-insensitive and zero-pads short hex AppIDs to 16 digits so
filename AppIDs match upstream table entries that omit leading zeros.

- Source (pinned): [Eric Zimmerman JumpList `AppIDs.txt`](https://github.com/EricZimmerman/JumpList/blob/fde58dd6b1f6082539d7e38f286241c1048ac31c/JumpList/Resources/AppIDs.txt)
  at commit `fde58dd6b1f6082539d7e38f286241c1048ac31c` (2026-02-03)
- License: **MIT** (Copyright (c) Eric R. Zimmerman) — see `THIRD_PARTY_NOTICES.md`
  and [license](https://github.com/EricZimmerman/JumpList/blob/fde58dd6b1f6082539d7e38f286241c1048ac31c/license)

No runtime fetch; the table is not taken from a WTFPL, GPL, or AGPL source.

## Custom destinations

Custom destinations are **not** OLE compound files. The container is:

1. A 12-byte header (format version 2, category count, reserved).
2. Category blocks (custom / known Frequent|Recent / Tasks).
3. Embedded shell-object entries: 16-byte LNK CLSID + MS-SHLLINK bytes.
4. Per-category footer `0xBABFFBAB`.

## Automatic destinations

Automatic destinations are OLE Compound Files (`D0 CF 11 E0 …`):

1. Open with `olefile` (BSD-2-Clause; see `THIRD_PARTY_NOTICES.md`).
2. Parse the `DestList` stream (v1 Win7; v2+ / v3 / v4 Win8–11).
3. Join each DestList entry to its numbered LNK stream (hex entry id).
4. Decode every LNK with shared `parse_lnk_bytes` / `ShellItems.py`.

Primary record time is the DestList last-access FILETIME (UTC). Orphan DestList
entries (no LNK stream) and orphan LNK streams (no DestList row) are still
emitted with a warning. Unknown DestList versions warn and do not crash.

## Pipeline

- Scanner: `jumplist.yaml`
  (`(?i)\.(?:automatic|custom)Destinations-ms$` → `jumplist2es`)
- Uploader: `jumplist2es.py` (`INDEX_NAME = "jumplist"`)
- Routing:
  - `*.customDestinations-ms` → `jumplist2es` by **file name**
  - OLE + `*.automaticDestinations-ms` → `jumplist2es`
  - Other OLE (Office) still has no parser

## OCSF

File System Activity Open (`class_uid` 1001, `activity_id` 14), same class as
`lnk`.

```bash
python validate_jumplist_ocsf.py --no-api
```

## Usage

JSONL only (no CSV CLI). Elasticsearch ingest is a structured stream — see
[`docs/parsers/README.md`](../../../../../docs/parsers/README.md).

From `backend/` (or `/app` in Docker):

```bash
python -m processor.parsers.shellitems.jump_lists.jumplist -o jsonl /path/to/AppId.customDestinations-ms
python -m processor.parsers.shellitems.jump_lists.jumplist -o jsonl /path/to/AppId.automaticDestinations-ms
```

Running `jumplist.py` by path is not supported (relative imports require the package).

## References

- [libyal Jump lists format](https://github.com/libyal/dtformats/blob/main/documentation/Jump%20lists%20format.asciidoc)
- [MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/)
- [MS-CFB](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/)
- [Jump List Forensics (SANS)](https://www.sans.org/white-papers/34069/)
- [Eric Zimmerman JumpList AppIDs.txt (MIT, pinned `fde58dd`)](https://github.com/EricZimmerman/JumpList/blob/fde58dd6b1f6082539d7e38f286241c1048ac31c/JumpList/Resources/AppIDs.txt)
