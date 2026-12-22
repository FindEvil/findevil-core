# LNK Files Parser

Parser for Windows Shell Link (`.lnk`) files (MS-SHLLINK).

## Overview

Emits **one OCSF File System Activity (Open)** record per shortcut into Elasticsearch index **`lnk`**, with ShellBags-compatible `unmapped.mft_reference` for joins to MFT / USN / ShellBags.

## Status

**Implemented** — see `spec/spec-architecture-windows-lnk-parser.md`.

## Usage

```bash
# CLI → JSONL
python lnk.py /path/to/shortcut.lnk -o jsonl

# OCSF validation (offline)
python validate_lnk_ocsf.py --no-api
```

## Pipeline

- Scanner: `lnk.yaml` (`(?i)\.lnk$` → `lnk2es`)
- Uploader: `lnk2es.py` (`INDEX_NAME = "lnk"`)
- IDList / MFT extension blocks: shared `../ShellItems.py`

## References

- [MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/)
- `OCSF_SCHEMA.md`
