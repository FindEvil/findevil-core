# Disk images spike (#508)

Parent: issue #503 (Spec v3.1 + stream-input addendum + Ryan's decisions). This spike settles open technical questions. **No production ingest behavior changes.**

## NTFS reader choice: **dfir-ntfs 1.1.20**

**Choice:** keep **dfir-ntfs 1.1.20** (already pinned in `requirements.txt` for `$LogFile`) for opening an NTFS volume from a seekable file-like object, extracting `$MFT`, and walking folders via `$I30` indexes.

**Why not pyfsntfs:** not required. dfir-ntfs already accepts a seekable stream (`FileSystemParser(volume_object, volume_offset)`), which matches the Spec v3.1 stream-input addendum (Veeam and similar will hand a stream without writing scratch first). pyfsntfs (libfsntfs) stays available later if we need it; it is **not** pinned by this spike.

**Evidence** (script: `scripts/disk-images/prove_ntfs_reader.py` on the public msuhanov sample opened as `io.BytesIO`):

| Check | Result |
| --- | --- |
| Open volume from seekable stream at partition offset | `FileSystemParser(BytesIO(raw), volume_offset=65536)` |
| Locate `/$MFT` | `MasterFileTableParser.get_file_record_by_path("/$MFT")` in use |
| Extract `$MFT` bytes | `FileSystemParser.read(file_size)` starts with `FILE` |
| Resolve nested paths from MFT | `build_full_paths` includes `/test/1.txt` |
| Directory-index walk (fallback shape) | `$I30` IndexAllocation walk finds `/test` and `/1.txt` |

Run locally (after `pip install` of `requirements.txt`):

```bash
python scripts/disk-images/fetch_samples.py
python scripts/disk-images/prove_ntfs_reader.py
```

## libyal container readers (pyewf / pyvhdi / pyvmdk)

Pinned in `requirements.txt` (PyPI package names → import names):

| PyPI | Import | Pin |
| --- | --- | --- |
| `libewf-python` | `pyewf` | `20260924` |
| `libvhdi-python` | `pyvhdi` | `20260901` |
| `libvmdk-python` | `pyvmdk` | `20260714` |

License: LGPL-3.0-or-later (same family as existing `libscca-python` / `libesedb-python`). Production notices: [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md) and roadmap [`docs/roadmap/disk-images.md`](../roadmap/disk-images.md).

`backend/Dockerfile` installs them via `requirements.txt`. A named stage `python-runtime-base` lets CI prove imports on **amd64 and arm64** without rebuilding Rust dump binaries under QEMU. Manylinux wheels exist for both `x86_64` and `aarch64` (Pilot is ARM).

CI: `.github/workflows/disk-images-spike.yml` job `libyal-import`.

## CI tools for building test images

The spike workflow installs and checks:

| Tool | Package (Ubuntu) | Role |
| --- | --- | --- |
| `ewfacquire` | `ewf-tools` | Derive E01 from raw |
| `qemu-img` | `qemu-utils` | Derive VHD / VHDX / VMDK |
| `mkntfs`, `ntfscp` | `ntfs-3g` | Tiny synthetic NTFS **without mounting** |

## Public-sample fetch script

- Manifest (committed, no binaries): `docs/disk-images/samples/manifest.json`
- Script: `scripts/disk-images/fetch_samples.py`
- Cache (gitignored): `.cache/disk-images/`
- Source chosen: **msuhanov/ntfs-samples** `ntfs-lastaccess.raw.gz` (CC0-1.0; nested `/test/1.txt`)
- Not chosen: jschicht `Tiny_NTFS` (issue's SampleTinyNtfsVolume candidate) — intentionally invalid / overlapped system files for WinPE `boot.sdi`
- Script derives from the public raw: E01, VHD, VHDX, VMDK, split raw; plus a 16 MiB synthetic NTFS (`mkntfs -F` + `ntfscp`) and the same derived set from it
- Writes `hashes.json` into the cache for every produced file. **Pinned in git:** only the public `.gz` / `.raw` SHA-256 values. qemu-img and ewfacquire embed timestamps, so derived-format hashes are run-local

## Pilot free scratch space

Spec v3.1: the free-scratch check needs room for the full image (presigned downloads land on scratch) plus the extracted `$MFT`. Prod **`celery-ingest`** uses disk-backed scratch at `/tmp/fe-ingest` (`INGEST_SCRATCH_ROOT`; see `docs/docker.md`). Operators must provision enough **host disk** for peak image + `$MFT` per concurrent ingest task.

**Spike finding:** this agent cannot see live Pilot host free space. Free scratch on the ingest volume **must be checked on the Pilot host** before large disk-image pulls. Likely follow-up: size scratch for peak image + `$MFT`, or (Later) range-read images from object storage without a full scratch copy.

## Explicit non-goals (this spike)

- No The Sleuth Kit / pytsk3 / dfVFS
- No production `extracting_image` phase, routing, or UI
- No client / triage data; placeholders only (`contoso`, `WS-01`)
- No committed binary disk images
