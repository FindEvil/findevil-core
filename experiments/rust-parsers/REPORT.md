# Phase 3: drop-in replacement (draft)

This branch wires `fe-evtx` / `fe-mft` as Find Evil Core's EVTX / MFT parser binaries.

- Default Docker binaries are `fe-evtx` and `fe-mft` (legacy fallback binaries have been removed).
- MFT CSV matches the MotW/ADS schema Find Evil Core expects (verified byte-for-byte on the public sample `$MFT` against the vendored dump).
- EVTX dump emits microsecond timestamps; OCSF accepts both microsecond and 100 ns `SystemTime` strings (same Unix ms).
- Coverage-guided fuzz targets live under `fuzz/` with a public/synthetic seed corpus; CI workflow `.github/workflows/rust-parser-fuzz.yml`.
- License write-up: `LICENSE_REVIEW.md` (flags open questions for counsel).

Phase 2 speed/memory numbers remain below for the library path.

# Can Find Evil write its own EVTX and MFT parsers?

Short answer: yes, as an experiment. After a second pass, the clean-room readers are faster than the open-source crates on the same machine and the same files, on one core and on four cores, and their memory stays flat as the file grows. They still match the crates on record counts and on the fields an analyst searches. They are not ready for a draft pull request into Find Evil Core.

Find Evil Core emits JSON (one event per line, attributes beside each element) for EVTX and structured records for MFT. This experiment documented the original clean-room shape.

## Speed and memory

Times are the middle of five runs on this machine (4 cores). Throughput is decimal megabytes per second. Memory is peak resident set (RSS) from `/proc/self/status` (`VmHWM`). The open-source MFT crate has no multi-core mode, so that cell is empty. Phase 1 is the first experiment build. Phase 2 is this pass. The crate column is a fresh measurement of `evtx` 0.8.4 and `mft` 0.6.1 next to phase 2; it matches the phase 1 crate numbers within a few milliseconds.

Files smaller than about 1 MB finish inside the timer's 1 ms step, so they are omitted from the speed table. Record counts for those files are in the correctness section.

### One core

| File | Size | Records | Phase 1 | Phase 2 | Crate |
|---|---:|---:|---|---|---|
| security.evtx | 2.2 MB | 2,261 | 66 ms, 33 MB/s, 5.6 MB | 15 ms, 145 MB/s, 2.9 MB | 50 ms, 43 MB/s, 3.5 MB |
| system.evtx | 1.1 MB | 1,881 | 33 ms, 34 MB/s, 4.9 MB | 10 ms, 112 MB/s, 3.0 MB | 31 ms, 36 MB/s, 3.5 MB |
| large.evtx | 48 MB | 52,003 | 1.52 s, 33 MB/s, 52 MB | 341 ms, 146 MB/s, 3.0 MB | 1.15 s, 43 MB/s, 3.6 MB |
| public.mft | 13 MB | 13,068 | 43 ms, 312 MB/s, 30 MB | 23 ms, 583 MB/s, 2.3 MB | 42 ms, 319 MB/s, 2.8 MB |
| large.mft | 64 MB | 65,536 | 234 ms, 287 MB/s, 133 MB | 82 ms, 818 MB/s, 2.2 MB | 178 ms, 377 MB/s, 2.5 MB |

### Four cores

| File | Phase 1 | Phase 2 | Crate |
|---|---|---|---|
| security.evtx | 34 ms, 64 MB/s, 8.7 MB | 5 ms, 433 MB/s, 4.2 MB | 16 ms, 135 MB/s, 4.8 MB |
| system.evtx | 16 ms, 70 MB/s, 8.1 MB | 4 ms, 280 MB/s, 4.4 MB | 10 ms, 112 MB/s, 4.9 MB |
| large.evtx | 0.69 s, 72 MB/s, 57 MB | 121 ms, 411 MB/s, 4.9 MB | 334 ms, 149 MB/s, 5.1 MB |
| public.mft | 46 ms, 291 MB/s, 32 MB | 8 ms, 1,675 MB/s, 4.4 MB | no multi-core mode |
| large.mft | 213 ms, 315 MB/s, 134 MB | 27 ms, 2,486 MB/s, 4.4 MB | no multi-core mode |

On the 48 MB event log, phase 2 is about 3.4× faster than the crate on one core and about 2.8× faster on four cores. Peak RSS stays near 3 MB on one core and near 5 MB on four cores, for both the 2 MB log and the 48 MB log. On the 64 MB file table, phase 2 is about 2.2× faster than the crate on one core, and four cores bring it to 27 ms. One-core MFT RSS is about 2.2 MB. Four-core MFT RSS is about 4.4 MB, because each worker keeps its own small cache of directory paths.

## What changed in phase 2

Event logs are read 64 KB at a time with `read_at` into a reused buffer. Four cores hand those chunk offsets to a thread pool and emit records in file order. Templates are parsed once per chunk and shared. JSON is written straight from the chunk bytes. The whole file is no longer loaded, and each record no longer builds a JSON tree.

File tables are read one record at a time into a reused buffer. Paths are built from a cache of directory names only, and a parent that is not a directory stops the walk (`[Unknown]\name`). Four cores split the table into ranges and keep output in entry order, with only a few batches in flight. Named `$DATA` streams are listed on each row. The file size is the first `$DATA` stream, which is what `mft` 0.6.1 reports, including a named stream such as `$SDS` or `Zone.Identifier`.

## Correctness

Record counts matched on every file.

| File | Records, both sides |
|---|---:|
| security.evtx | 2,261 |
| system.evtx | 1,881 |
| two small attack samples | 12 and 4 |
| large.evtx | 52,003 |
| sample.mft | 200 |
| public.mft | 13,068 |
| large.mft | 65,536 |

**Event logs.** Event id, provider, channel, and computer matched on every compared event. Timestamps are the same moment. Windows stores them in steps of 100 nanoseconds. Our JSON keeps that precision. The crate stops at millionths of a second, so the strings differ and the raw ticks in the file match ours. On the public security log, 26 of 2,261 events also differ inside the event details, and every one of those is that same rounding. On the system log, 261 of 1,881 detail blocks differ: 243 are time rounding, and 18 are an empty `Binary` or `Data` placeholder. The crate prints the placeholder as null. We leave it out. The format spec says an optional empty substitution should not create an element. The large log is the security log repeated, and the same diffs scale with it (598 detail blocks, all of that rounding).

**File tables.** On the public `$MFT`, entry number, sequence, in-use flag, directory flag, filename, parent, path, and size matched for all 13,068 records. The two size gaps from phase 1 are gone: size now follows the first `$DATA` stream, so the named security stream and the named zone stream agree with the crate. Paths that used to walk through a non-directory parent now stop at `[Unknown]`, which is what the crate prints. Ten records also carry a `streams` array of named data streams. The published crate's row has no such column, so the comparison does not score it; the bytes are still parsed.

Timestamps on the file table are the same 100-nanosecond story. The raw ticks match our text. That is why the harness still counts thousands of timestamp-string differences. They are not different moments.

A filename that lives only on an extension record stays on that extension. Phase 1 copied it onto the base record, which disagreed with the crate. Phase 2 does not.

## Robustness

Each damaged file was parsed in its own process, with a 20 second limit. Nothing panicked, hung, or crashed. Counts are the same or better than phase 1.

| Damage | Phase 2 | Crate |
|---|---|---|
| Event log cut to 100 bytes | 0 events, clean exit | 0 events, clean exit (1 failed record) |
| Event log cut in half | 1,451 events | 1,414 events |
| One flipped byte | 2,261 events, chunk data checksum flagged | 2,260 events, 1 error |
| File checksum zeroed | 2,261 events, bad file checksum flagged | 2,261 events |
| First chunk zeroed | 2,170 events | 2,170 events |
| Record length set to the maximum 32-bit value | 2,260 events, checksum flagged | 2,171 events |
| MFT cut to 100 bytes | refuses the file (shorter than one record) | 0 records, clean exit |
| Broken fix-up on one record | 200 records, mismatch reported | 200 records |
| Attribute length set to the maximum 32-bit value | 200 records | 200 records |
| One record zeroed | 199 records, empty record skipped | 199 records |

Property tests still throw random buffers at both parsers. They passed. A coverage-guided `cargo-fuzz` / libFuzzer campaign was not run: that needs a nightly toolchain and `cargo-fuzz`, which are not installed here. A release smoke test (`fe-compare` example `fuzzsmoke`) fed random buffers and bit-flips of the public security log into both parsers for 10 minutes: 62,136 inputs, zero panics. That is one campaign covering both parsers, not ten minutes of libFuzzer on each.

## Profiling

`perf` and `cargo flamegraph` could not be used. This kernel is 6.18, and the matching `linux-tools` package is not available. Criterion microbenchmarks were not added. The numbers above are release binaries, median of five, and heaptrack on the public security log and the public `$MFT` (one core).

Heaptrack, security.evtx, one core:

| | Allocations | Peak heap | Hottest site |
|---|---:|---:|---|
| Phase 1 | 1,574,837 | 2.91 MB of heap, on top of the whole 2.2 MB file | `fs::read` of the file (2.17 MB), then building a JSON map per value (`insert_node` / `push_key`, 836,035 allocations, 484 KB peak) and decoding UTF-16 while reparsing every template |
| Phase 2 | 293,345 | 377 KB | Escaping UTF-16 straight into the output string (`escape_utf16` / `write_raw`), then the per-object key list in `write_body` |

Heaptrack, public.mft, one core:

| | Allocations | Peak heap | Hottest site |
|---|---:|---:|---|
| Phase 1 | 860,019 | 26.8 MB | `fs::read` of the 13 MB file, then retaining every row (`take_entry`, 8.58 MB) and `FileRec::to_json` (339,752 calls) |
| Phase 2 | 340,163 | 171 KB | Formatting each timestamp with chrono (`to_rfc3339_opts`, 104,496 calls) and cloning directory-path strings into the cache (about 46 KB) |

No allocation leaks in any of the four profiles. The remaining hot spots are string formatting, not the file itself.

## What is still weaker

- Timestamp text is more precise than the crate, so a byte-for-byte JSON diff will not be empty. Search fields match. A downstream pipeline that compares timestamp strings would need to accept the extra digits.
- Empty optional substitutions are omitted. The crate sometimes prints `Binary: null` or `Data: null`.
- Named streams are present, but Find Evil Core's vendored MFT fork also has Mark-of-the-Web columns this experiment does not emit.
- Four-core MFT RSS is about 4.4 MB, a bit above the one-core 2.2 MB, because each worker keeps a directory cache.
- The in-memory `parse_mft` helper still holds every row. The command-line tool and the benchmark use the streaming reader.
- There is no coverage-guided fuzzer, and no `perf` profile of instruction hot spots.

## Ready for a draft pull request?

No.

The parsers are fast enough and small enough to be a credible replacement, and the correctness wins from phase 1 are still there. A draft pull request into Find Evil Core would still need all of the following, and this branch does not do them:

1. Wire the binaries in at Find Evil Core's EVTX and MFT call sites, and pass Find Evil Core's current parser tests. This experiment was not allowed to touch those call sites.
2. Decide that 100-nanosecond timestamps and omitted null placeholders are acceptable to the OCSF and search pipeline. Record counts and searched fields already match.
3. Match the extra columns Find Evil Core's vendored MFT fork emits (named streams are a start; Mark-of-the-Web fields are not done).
4. Run a coverage-guided fuzz campaign on nightly, and keep the property tests in CI.
5. A license review of the provenance notes below before any dual-license of this code.

## Where this lives

Branch: `cursor/rust-parser-experiment-5200`

This report: `experiments/rust-parsers/REPORT.md`

Crates: `experiments/rust-parsers/fe-evtx`, `fe-mft`, and `fe-compare`. No pull request was opened, and Find Evil Core's parsers were not modified.

## Provenance

`fe-evtx` and `fe-mft` were written from published format specifications and from hex checks of public sample files. Phase 2 changed how those parsers read and write. It did not copy or closely paraphrase code from the `evtx` or `mft` crates, and not from GPL parsers such as libevtx, libfsntfs, yarp, or dfir-ntfs. Those open-source crates are linked only by the comparison harness, as dev-dependencies, so it can run them on the same files.

Specifications used:

- Joachim Metz, *Windows XML Event Log (EVTX) format specification*, libyal `libevtx` documentation (GNU Free Documentation License). File header, chunks, record framing, checksums, and binary XML tokens, templates, substitutions, and value types.
- Joachim Metz, *New Technologies File System (NTFS) format specification*, libyal `libfsntfs` documentation (GNU Free Documentation License). MFT record header, fix-ups, attribute headers, `$STANDARD_INFORMATION`, `$ATTRIBUTE_LIST`, `$FILE_NAME`, `$DATA` (including named streams), and runlists.
- Microsoft FILETIME (100-nanosecond ticks since 1601-01-01 UTC) and the NT security identifier layout (revision, 6-byte authority, sub-authorities), as published in Microsoft Windows documentation.
- CRC-32 as in RFC 1952. On the public `security.evtx` sample, the stored file checksum matches the first 120 bytes, the chunk header checksum matches bytes 0–120 plus 128–512, and the record checksum matches bytes 512 through the free-space offset. Chunk count at file offset 42 is a 4-byte count, which matches the EVTX spec and the bytes `1a 00 00 00` (26) in that sample. The first template in that file sits where the spec says an inline template definition starts.

The sample files are public: the `evtx` project's `security.evtx` and `system.evtx`, two files from EVTX-ATTACK-SAMPLES, and a public `$MFT` sample. Large files were made by repeating public chunks or by generating records. No customer evidence was used or committed.
