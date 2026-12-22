# How Find Evil Core chooses a parser for a file

Find Evil Core decides which parser should handle an evidence file in this order:

1. **Signature (magic bytes / header)** — read the start of the file and match known formats.
2. **Filename** — if the signature is ambiguous (or missing), use the basename as a hint.
3. **Extension** — last resort when only an extension is available (for example `.evtx`).

Signature wins when it is present. The name is only used to break ties or when there is no usable header.

## What gets recorded

For each file that is queued, Find Evil Core stores:

- which parser was chosen
- how it was chosen (`signature`, `name`, or `extension`)
- a confidence score
- the detected type (when known)
- any conflicts (signature vs name disagreements)

## Signatures we recognize today

| Header idea | Detected type | Typical parser |
|---|---|---|
| `regf` | registry hive | `registry` (and `shellbags2es` for NTUSER/UsrClass) |
| `ElfFile` | EVTX | `evtx` |
| `FILE` / `FILE0` | MFT | `mft2es` |
| `4C 00 00 00` + LNK CLSID | shortcut | `lnk2es` |
| `D0 CF 11 E0 …` (OLE) | OLE compound | `jumplist2es` when `*.automaticDestinations-ms`; other OLE (Office) has no parser |
| (no signature) | Jump List custom destinations | `jumplist2es` by `*.customDestinations-ms` file name |
| `EF CD AB 89` (ESE) | ESE database | `browser_activity2es`, `ual2es`, or `srum2es` (name breaks the tie) |
| `SQLite format 3` | SQLite | `activities_cache2es`, `browser_activity2es`, or `mpenginedb2es` (name breaks the tie; an encrypted `mpenginedb.db` routes by name) |
| `MAM\x04` or `SCCA` | Prefetch | `prefetch2es` |
| VBK `StorageHeader` (format 9/13, `Initialized = 1`, digest `md5`) | `veeam_vbk` | Ingest opens the container, then reuses disk-image parsers on inner disks (`extracting_image`) |
| `EVF\x09\x0d\x0a\xff\x00` | EWF (E01) | *(none — ingest `extracting_image`)* |
| `vhdxfile` | VHDX | *(none — ingest `extracting_image`)* |
| `conectix` (footer for fixed VHD) | VHD | *(none — ingest `extracting_image`)* |
| `KDMV` or `# Disk DescriptorFile` | VMDK | *(none — ingest `extracting_image`)* |
| MBR `55 AA`, protective GPT MBR, or NTFS boot on `.dd`/`.raw`/`.img`/`.001` | Raw disk image | *(none — ingest `extracting_image`)* |

Disk image and VBK signatures set `detected_type` but **do not** route to a row parser. Offline upload, cloud-bucket intake, or a top-level archive triggers the `extracting_image` ingest path (see [parse-pipeline.md](parse-pipeline.md)). Extensions such as `.e01`, `.vhd`, `.vhdx`, `.vmdk`, and `.vbk` are hints when magic is absent.

## Memory images (MemProcFS)

Evaluated **after** disk-image ingest and alongside other signatures. Implementation: `processor.memory_routing`.

| Signal | Detected type | Parser | Notes |
| --- | --- | --- | --- |
| `PAGEDUMP` / `PAGEDU64` header | `windows_crash_dump` | `memory2es` | Requires size ≥ `MEMORY_IMAGE_MIN_BYTES` (default 256 MiB) |
| `.raw` / `.mem` / `.vmem` / `.dmp` | `windows_memory_dump` | `memory2es` | Same size floor; confidence lower than signature match |
| (excluded basenames) | — | — | `hiberfil.sys`, `pagefile.sys`, `swapfile.sys` |
| `.img` | — | — | Not routed as memory in v1 (disk/raw ambiguity) |

Parser runs on the **`memory`** Celery queue (`memory2es` → `memory` Artifact family). Command lines from memory are indexed **unredacted** per Spec v2. Operator limits and symbol modes: [`docs/memory/operator.md`](memory/operator.md).

Filename patterns in each parser’s YAML file still matter for collector renames such as `$LogFile_` and `$UsnJrnl_$J`, and for case-insensitive hive names.

## How to add a new signature

1. Open `backend/processor/file_type_detector.py`.
2. Add the magic bytes constant and a branch in `detect_signature()` that returns a `SignatureMatch` with:
   - `detected_type` — short stable name
   - `confidence` — usually around `0.9`–`0.98`
   - `candidate_parsers` — existing parser names from `parser_registry.py`
3. If more than one parser can share the signature, teach `choose_parser_for_signature()` (or `name_hint_parsers()`) how the filename picks the winner.
4. Drop a tiny synthetic header file under `backend/processor/testdata/routing_golden/` (headers only, no real evidence).
5. Extend `backend/processor/test_routing_confidence.py` so the new sample routes to the expected parser, including a renamed basename.
6. Run: `DJANGO_USE_SQLITE_TESTS=1 python manage.py test processor.test_routing_confidence`

Do not commit real triage packages or client hostnames. Use placeholders such as `contoso`, `WS-01`, and `alice`.
