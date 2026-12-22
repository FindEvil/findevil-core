# License and provenance review (Phase 3)

**Status:** ready for counsel review before merge. This note is not legal advice.

## Find Evil Core license

Find Evil Core is released under the **GNU Affero General Public License v3.0 or later** (`LICENSE` at the repository root). Third-party components remain under their own licenses; see `THIRD_PARTY_NOTICES.md`.

## Find Evil parsers (`fe-evtx`, `fe-mft`)

These crates live under `experiments/rust-parsers/` and ship as the default `fe-evtx` / `fe-mft` binaries in the backend image.

| Item | Detail |
|---|---|
| Authorship | Written for Find Evil from published format specifications and hex checks of **public** sample files |
| Prior exposure | Before clean-room coding, the implementing agent read Find Evil Core’s prior EVTX/MFT dump CLI specs (flags, CSV/JSONL/MotW shape, Docker wiring). Implementation did not copy that code; counsel should still treat prior exposure as relevant for originality review |
| Not derived from | Any external EVTX/MFT parser crate or GPL/LGPL tools (libevtx, libfsntfs, yarp, dfir-ntfs) — aside from the prior-exposure note above |
| Specs used | Joachim Metz EVTX and NTFS format documents (GFDL — documentation only; no code copied); Microsoft FILETIME / SID / FILE_ATTRIBUTE docs; RFC 1952 CRC-32; public Zone.Identifier / ZoneTransfer MotW layout |
| Crate `license` field | `AGPL-3.0-or-later` (aligned with Find Evil Core) |
| Dependencies | Generic crates only (`chrono`, `crc32fast`, `encoding_rs`, `rayon`, `serde_json`, `thiserror`, `getrandom`, …). No EVTX/MFT/NTFS format crates |

## Find Evil registry spike (`fe-registry` + `registry-compare`)

Lives under `experiments/rust-parsers/registry-spike/` (separate Cargo workspace; parent workspace `exclude`). Spike only — not wired into production or the backend image. Written report: `docs/parsers/registry-hive-spike.md` (#392 / closes #358).

| Item | Detail |
|---|---|
| Authorship | Clean-room REGF reader for the #358 spike from published format documentation and **synthetic** in-test hives (plus optional public sample files fetched into a gitignored cache) |
| Prior exposure | **None** of YARP or notatin **source, tests, or internals** was read for `fe-registry` implementation (tickets #389 and #390). The agent read: Joachim Metz REGF format asciidoc (libyal/libregf documentation, GFDL — spec only); published REGF transaction-log layout summaries (fileformats.org new-format / HvLE section; Maxim Suhanov *Windows registry file format specification* markdown — format documentation, not YARP source); Google Project Zero “Windows Registry Adventure #5” (public blog, cell free/allocated rules); a third-party field-offset summary (`HiveWalker` `docs/regf-format.md`) used only as a cross-check of public layout tables; public Marvin32 references (floodyberry/Marvin32 and .NET `Marvin.cs` — hash algorithm only); issue/spec text for #358/#389/#390; and this repo’s `fe-evtx` CLI / property-test shape. Ticket #391 (`registry-compare`) calls **notatin’s public API only** as a comparison harness (same pattern as `fe-compare` + `evtx`); that harness work does not alter the fe-registry prior-exposure statement above. Sample **binaries** are fetched by script into a gitignored cache and are never committed |
| Not derived from | YARP (GPL-3.0), notatin (Apache-2.0), libregf code, williballenthin Registry (Apache-2.0) |
| Specs used | Metz *Windows NT Registry File (REGF) format* (**GFDL — documentation / spec-only**; no GFDL text copied into the repo); published HvLE / dual-log recovery rules; Microsoft REG_* type identifiers and FILETIME as public format facts; Marvin32 (MIT/.NET) for HvLE Hash-1/Hash-2 |
| Crate `license` field | `fe-registry` and `registry-compare`: `AGPL-3.0-or-later`, `publish = false` |
| Dependencies (`fe-registry`) | Generic crates only (`serde_json`, `sha2`, `thiserror`; `proptest` as a dev-dependency). No registry-format crates |
| Ticket #390 notes | New-format (HvLE) `.LOG1`/`.LOG2` replay implemented. **Old-format (`DIRT`) log replay was skipped** (capped stretch). Deleted recovery reports `deleted_kind` = `unallocated` \| `slack`. |

### Sample-data licenses (fetched only; never committed)

| Set | Upstream | License | How used |
|---|---|---|---|
| YARP `hives_for_tests/` (NewDirtyHive1, OldDirtyHive, DeletedDataHive, DeletedTreeHive, TruncatedHive, TruncatedDirtyHive, BigDataHive, SlackHive + Windows-recovered references) | [msuhanov/yarp](https://github.com/msuhanov/yarp) @ `125729d…` | **GPL-3.0** | Harness inputs / references; SHA-256 pinned in `samples/manifest.json`; gitignored `cache/` |
| notatin `test_data/` (`system` + logs, `NTUSER.DAT`, `win7_ntuser.dat`) | [strozfriedberg/notatin](https://github.com/strozfriedberg/notatin) @ `ae3a706…` | **Apache-2.0** | Same |
| Synthetic truncations (25/50/75%) | Derived from a public manifest hive by `truncate-samples.sh` | Same as source hive | gitignored `cache/truncated/` |
| XP-era plain `.LOG` | — | — | **No public sample** (manifest `unavailable`) |
| YARP baseline tool | yarp git **1.0.33** | **GPL-3.0** | Separate Python process only; never linked into Rust |

### Crates considered (comparison / baseline)

| Crate / tool | Role | License | Linked into FE Rust? |
|---|---|---|---|
| `fe-registry` | Clean-room reader under test | AGPL-3.0-or-later | n/a (is FE) |
| `registry-compare` | Spike harness | AGPL-3.0-or-later | n/a |
| `notatin` `=1.0.1` | Comparison reader (public API) | Apache-2.0 | Yes — spike workspace only; **nom pinned to 7.1.3** in `registry-spike/Cargo.lock` |
| YARP `1.0.33` | Today’s production-path baseline | GPL-3.0 | **No** (own process) |
| williballenthin Registry (retired from Find Evil Core #407) | Was ShellBags-only; out of spike scope / not linked | Apache-2.0 (PyPI 1.3.1) | No |

### `notatin` 1.0.1 transitive dependency licenses

Regenerated from the packages resolved in `experiments/rust-parsers/registry-spike/Cargo.lock` reachable from `notatin` 1.0.1 (BFS over lockfile deps + `cargo metadata --offline` license fields for each package). Every SPDX family present in that tree:

| License family (SPDX-ish) | Examples in tree |
|---|---|
| Apache-2.0 | `notatin` |
| MIT OR Apache-2.0 / Apache-2.0 OR MIT / MIT/Apache-2.0 / Apache-2.0/MIT | `bitflags`, `chrono`, `serde`, `serde_json`, `thiserror`, `syn`, `num*`, `regex*`, `hashbrown`, `indexmap`, `libc`, `windows-sys`, `winstructs`, `paste`, `proc-macro2`, `quote`, `smallvec`, `md5`, `signal-hook`, `minimal-lexical`, … |
| MIT | `nom` **7.1.3** (pinned), `crossterm`, `crossterm_winapi`, `strum_macros`, `derive_more`, `derive_more-impl`, `enum-primitive-derive`, `mio`, `zmij`, `slab`, `convert_case`, `redox_syscall` |
| Unlicense OR MIT | `memchr`, `aho-corasick`, `byteorder` |
| CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | `blake3` |
| CC0-1.0 OR MIT-0 OR Apache-2.0 | `constant_time_eq` |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `rustix`, `linux-raw-sys`, `wasi` |
| Zlib | `foldhash` (via `serde_json` / `hashbrown` stack) |
| (MIT OR Apache-2.0) AND Unicode-3.0 | `unicode-ident` |

**AGPL compatibility (library use):** the resolved notatin tree’s license set is MIT / Apache-2.0 / Unlicense / CC0 / MIT-0 / Unicode-3.0 / **Zlib** / **Apache-2.0 WITH LLVM-exception** (and duals that include those). No GPL/LGPL crates appear. Counsel should still confirm distribution of a binary that statically links Apache-2.0 `notatin` next to AGPL `registry-compare` for an experiment-only tool.

**Maintenance note (also in the spike report):** crates.io last release 1.0.1 (Aug 2023); GitHub activity through Oct 2025 without a new crates.io cut; build breaks without the nom 7.1.3 pin.

## Prefetch evaluation spike (`frnsc-prefetch` vs libscca)

Lives under `experiments/rust-parsers/prefetch-spike/` (separate Cargo workspace; parent workspace `exclude`). Comparison-only — not wired into production or the backend image. Written report: `docs/parsers/prefetch-frnsc-eval.md` (#399 / parent #365).

| Item | Detail |
|---|---|
| Candidate | `frnsc-prefetch` **0.13.4** (ForensicRS) — crates.io **MIT** |
| Baseline | Production `libscca-python==20260527` / `pyscca` — **LGPL-3.0-or-later** (unchanged; not linked into the Rust CLI) |
| Harness crate | `prefetch-compare` — `AGPL-3.0-or-later`, `publish = false` |
| Sample binaries | Public MIT (Eric Zimmerman Prefetch fixtures) and Apache-2.0 (plaso) `.pf` files via Sootmark/prefetch mirrors; SHA-256 pinned; gitignored `cache/` only |

### `prefetch-compare` / `frnsc-prefetch` 0.13.4 transitive dependency licenses

Regenerated from the packages resolved in `experiments/rust-parsers/prefetch-spike/Cargo.lock` reachable from `prefetch-compare` (BFS over lockfile deps + `cargo metadata --offline` license fields for each package). Every SPDX family present in that tree:

| License family (SPDX-ish) | Examples in tree |
|---|---|
| MIT | `frnsc-prefetch`, `forensic-rs`, `zmij` |
| MIT OR Apache-2.0 / Apache-2.0 OR MIT | `serde_json`, `serde`, `serde_core`, `serde_derive`, `itoa`, `crc32fast`, `cfg-if`, `syn`, `proc-macro2`, `quote` |
| Unlicense OR MIT | `memchr` (via `serde_json`) |
| (MIT OR Apache-2.0) AND Unicode-3.0 | `unicode-ident` |
| AGPL-3.0-or-later | `prefetch-compare` (harness; not a third-party dep) |

**AGPL compatibility (library use):** the resolved tree’s third-party license set is MIT / Apache-2.0 / Unlicense (and duals that include those) plus Unicode-3.0 on `unicode-ident`. No GPL/LGPL crates appear. Counsel should still confirm distribution of a future AGPL Find Evil Core binary that statically links MIT `frnsc-prefetch` / `forensic-rs` if a production switch is pursued.

## Legacy fallback parsers

Legacy EVTX and MFT fallback crates, binaries, and runtime toggles have been removed completely; `fe-evtx` and `fe-mft` are used unconditionally.

## Compatibility with AGPL-3.0

- Shipping Find Evil parsers **as AGPL-3.0-or-later** inside an AGPL Find Evil Core release is consistent.
- The Metz **GFDL** documents were used as **specifications only**. No GFDL text is copied into the repository. Counsel should confirm that “implementation from a GFDL format description” is acceptable for any dual-license plans outside Find Evil Core.

## Uncertain — flag for counsel

1. Whether any clean-room originality review is needed before advertising a dual-license of `fe-evtx` outside Find Evil Core.
2. Whether MotW / Zone.Identifier parsing (INI `ZoneId` / `HostUrl` / `ReferrerUrl`) should cite any Microsoft documentation notice beyond ordinary use of public format facts.
3. **Existing `fe-compare` is licensed `MIT OR Apache-2.0` while linking AGPL-3.0-or-later crates (`fe-evtx`, `fe-mft`).** Spec v2 / #392 ask counsel to review that combination. The registry spike harness (`registry-compare`) is deliberately **AGPL-3.0-or-later** to avoid repeating that mismatch for `fe-registry`.
4. Registry spike: Metz REGF **GFDL** used as **spec-only** (no GFDL text in-repo); GPL-3.0 YARP **sample binaries** fetched into a gitignored cache only — confirm that is acceptable for CI/developer machines that download them.
5. Shipping or dual-licensing `fe-registry` outside Find Evil Core after any later production wire-up (clean-room claim + prior-exposure statement above).

## What this review is not

- Not a clearance to relicense third-party code.
- Not legal advice.
