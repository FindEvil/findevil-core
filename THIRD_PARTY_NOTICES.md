# Third-party notices

Find Evil Core is copyright Find Evil LLC and is licensed under the GNU Affero General Public License, version 3 or any later version. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md). For a generated package inventory, see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). For flagged GPL / SSPL / ELv2 items, see [docs/licensing/dependency-review.md](docs/licensing/dependency-review.md).

The components below are not Find Evil's. Each one keeps its own license. This file records what is in the tree, what the image build fetches, and what an operator clones separately. Licenses were checked in this repository and against upstream on 10 December 2026 (inventory regeneration 15 December 2026).

Nothing here blocks releasing Find Evil Core under the AGPL. Two libraries are GPL-3.0 rather than a permissive license. That combination is allowed. The notes under "For counsel" are the items a lawyer should read before the public repository is published.

## Summary

| Component | Where it lives | License | Fit with AGPL-3.0 |
| --- | --- | --- | --- |
| Find Evil EVTX/MFT dumps (`fe-evtx`, `fe-mft`) | `experiments/rust-parsers/` (default image `fe-evtx` / `fe-mft`) | AGPL-3.0-or-later | Same family as Find Evil Core. See `experiments/rust-parsers/LICENSE_REVIEW.md`. |
| usnjrnl.py (Adam Witt) | Vendored, edited | Apache-2.0 | Compatible. Keep the copyright header. |
| libscca-python, libesedb-python (Joachim Metz / libyal) | Installed at image build | LGPL-3.0-or-later | Compatible. The libraries stay LGPL. |
| libewf-python, libvhdi-python, libvmdk-python (Joachim Metz / libyal) | Installed at image build (imports: pyewf, pyvhdi, pyvmdk) | LGPL-3.0-or-later | Compatible. The libraries stay LGPL. Disk-image ingest (#503 / #512). |
| MemProcFS + LeechCore (Ulf Frisk) | Fetched into `backend/memory` worker image from pinned GitHub release tarballs (not pip) | AGPL-3.0 (MemProcFS); GPL-3.0 (LeechCore and some helpers); Apache-2.0/MIT (`libpdbcrust`) | Compatible. Closed-source `leechcore_driver.so` is stripped and must not ship. Full file list: `docs/memory/license-inventory.md`. Production memory ingest (#504 / #517–#521). |
| MemProcFS `info.db` | Shipped in `backend/memory` image from the same release | MemProcFS release data (SQLite offsets); unused Elastic Yara rows stay disabled | Do not accept Elastic License 2.0. Offline symbol/type cache for memory analysis. |
| Windows Shell Item format notes (Joachim Metz) | Vendored document | GFDL-1.3-or-later | Compatible as a separate document. Not relicensed under the AGPL. |
| yarp 1.0.33 and dfir-ntfs 1.1.20 | Fetched at image build | GPL-3.0 | Compatible. GPL-3.0 may be combined with AGPL-3.0. yarp covers registry and ShellBags. |
| Hayabusa rules (Yamato Security) | Not in git. Operators clone them | Detection Rule License 1.1 | Not part of this release. Do not relicense the rules as AGPL. |
| ual.py (BriMor Labs) | Vendored | BSD-3-Clause | Compatible. Keep the copyright notice. |
| olefile (Philippe Lagadec) | Installed at image build | BSD-2-Clause | Compatible. Keep the copyright notice. |
| Jump List AppIDs table (Eric R. Zimmerman) | Vendored snapshot (`jump_lists/app_ids.py`) | MIT | Compatible. Keep the attribution. |
| plaso `win10-Amcache.hve` test hive | `backend/processor/parsers/amcache/testdata/` | Apache-2.0 | Compatible. Fixture only; keep provenance. |
| dfwinreg `SYSTEM` test hive | Downloaded into `backend/processor/parsers/shimcache/testdata/cache/` (gitignored) | Apache-2.0 | Compatible. Fixture only; see shimcache testdata README. |
| ShellBags golden public hives (notatin, Eric Zimmerman Registry) | Fetched at test time into `shellbags/public_samples/cache/` (gitignored); golden JSONL committed | Apache-2.0 / MIT | Compatible. Derived parser output only; keep provenance. |
| pyvelociraptor (Velocidex) | Installed at image build (`requirements.txt`) | MIT | Compatible. Keep the license notice. |
| grpcio / grpcio-tools (gRPC authors) | Installed at image build with pyvelociraptor | Apache-2.0 | Compatible. Keep the version pins. |
| protobuf | Installed at image build with pyvelociraptor | BSD-3-Clause | Compatible. Keep the version pin. |
| MpEngineDb RC4 key constant (published by Protokol-7 et al.) | `backend/processor/parsers/defender/mpenginedb/known_keys.json` only | Interoperability fact published under MIT research; no MIT source ported | Compatible as data. Clean-room decryptor. See counsel item 6. |
| dissect.archive (Fox-IT / NCC Group) | Installed at image build (`dissect.archive==1.8`) | AGPL-3.0-or-later | Same license family as Find Evil Core. Third-party AGPL dependency; see counsel item 10 and [`docs/veeam-backups/spike.md`](docs/veeam-backups/spike.md). Own parser tracked in #507. |
| dissect.cstruct | Pulled in with dissect.archive | Apache-2.0 | Compatible. |
| dissect.util | Pulled in with dissect.archive | Apache-2.0 | Compatible. |

## Find Evil EVTX and MFT dumps

Default Linux binaries in `backend/Dockerfile` are built from `experiments/rust-parsers/` (`fe-evtx`, `fe-mft`) as `/usr/local/bin/fe-evtx` and `/usr/local/bin/fe-mft`. They are Find Evil clean-room readers under AGPL-3.0-or-later. Provenance and open questions for counsel are in `experiments/rust-parsers/LICENSE_REVIEW.md`.

## usnjrnl.py

`backend/processor/parsers/usnjrnl/usnjrnl.py` begins with Copyright 2017 Adam Witt, Apache License 2.0, and notes an edit by rvital in 2024. The header points at <http://www.apache.org/licenses/LICENSE-2.0>. The full Apache-2.0 text is already in the tree as the crates' `LICENSE-APACHE` files.

Upstream is <https://github.com/PoorBillionaire/USN-Journal-Parser>. Its `LICENSE` file is Apache-2.0, Copyright 2021 Adam Witt. Same license. The year on the upstream repository license differs from the 2017 line in the file we ship. The file's own header is the notice to keep.

Apache-2.0 code may be included in an AGPL program. The Apache notices stay.

## libscca-python and libesedb-python

Not copied into git. `requirements.txt` pins them, and `backend/Dockerfile` installs them while building the image (they compile native extensions):

- `libscca-python==20260527` — Python bindings for [libscca](https://github.com/libyal/libscca) (Windows Prefetch / SCCA)
- `libesedb-python==20240420` — Python bindings for [libesedb](https://github.com/libyal/libesedb) (ESE database)

Upstream projects state **LGPL-3.0-or-later**. PyPI states the same for these versions: `libscca-python` 20260527 uses the SPDX expression `LGPL-3.0-or-later`, and `libesedb-python` 20240420 is classified as GNU Lesser General Public License v3 or later.

LGPL-3.0-or-later can be linked into an AGPL-3.0 program. Find Evil Core does not have to become LGPL. The libraries themselves stay LGPL. Anyone who ships a built image should be able to point at these version pins so a recipient can get the corresponding library source from upstream.

## Windows Shell Item format notes

`backend/processor/parsers/shellitems/Windows Shell Item format.asciidoc` is Joachim Metz's format notes for the libyal project. The copy in this tree says:

- Copyright (C) 2010-2024, Joachim Metz
- GNU Free Documentation License, version 1.3 or any later version
- No invariant sections, no front-cover texts, and no back-cover texts
- The GFDL text is included later in the same file (the section "GNU Free Documentation License")

Upstream is the same document in [libfwsi](https://github.com/libyal/libfwsi/blob/main/documentation/Windows%20Shell%20Item%20format.asciidoc). On 10 December 2026 the upstream copyright line reads 2010-2026 and the license is still GFDL-1.3-or-later with no invariant sections. The file in this tree is an older snapshot (the year stops at 2024).

This is a document license, not a software license. The notes stay under the GFDL. The AGPL does not replace it. Keeping the document in the repository is fine because it is a separate work, the license text is in the file, and there are no invariant sections.

The directory `libfwsi-20240423/` mentioned in `backend/processor/parsers/shellitems/README.md` is not in this tree. The libfwsi code itself is not vendored.

That same README says the shell-items folder is Apache-2.0 and points at LICENSE files. Those LICENSE files are not in the folder. The Python sources there (`ShellItems.py`, `shellbags/shellbags.py`, and the others) have no copyright header. Only the format notes carry a license. Treat the notes as GFDL. Do not describe them as Apache-2.0 or as AGPL.

## libewf, libvhdi, and libvmdk (disk image containers)

Not copied into git. `requirements.txt` pins PyPI packages that compile native extensions at image build (same path as `libscca-python`):

| PyPI | Import | Pin (2026-12) | Upstream |
| --- | --- | --- | --- |
| `libewf-python` | `pyewf` | `20260924` | [libewf](https://github.com/libyal/libewf) — E01/Ex01 read-only |
| `libvhdi-python` | `pyvhdi` | `20260901` | [libvhdi](https://github.com/libyal/libvhdi) — VHD/VHDX |
| `libvmdk-python` | `pyvmdk` | `20260714` | [libvmdk](https://github.com/libyal/libvmdk) — VMDK |

Each upstream project states **LGPL-3.0-or-later**. LGPL-3.0-or-later may be linked into an AGPL-3.0 program; the native libraries stay LGPL. Find Evil Core uses them only to open disk images read-only (`processor.disk_images`).

**Deliberately not shipped:** [The Sleuth Kit](https://github.com/sleuthkit/sleuthkit) / **pytsk3**, [dfVFS](https://github.com/log2timeline/dfvfs), and **pyfsntfs** (libfsntfs). TSK’s CPL/IPL terms need counsel before any bundle; dfVFS would pull pytsk3 underneath. v1 NTFS uses **dfir-ntfs** (GPL-3.0) on a seekable stream instead of pyfsntfs.

## yarp and dfir-ntfs

Not copied into git. `requirements.txt` fetches them when the image is built:

- `yarp @ git+https://github.com/msuhanov/yarp.git@1.0.33` — Windows registry hives. Used by the registry parser and by ShellBags (via `processor.parsers.registry.hive_reader` / `registry_recovery.open_hive_with_recovery`).
- `dfir-ntfs @ git+https://github.com/msuhanov/dfir_ntfs.git@1.1.20` — NTFS `$LogFile` and disk-image NTFS listing / `$MFT` extraction (`processor.disk_images`).

At those tags, each project's ReadMe says: "This project is made available under the terms of the GNU GPL, version 3." The `License` file at each tag is the standard GNU GPL version 3 text. GitHub labels both repositories GPL-3.0.

GPL-3.0 and AGPL-3.0 can be combined. Section 13 of GPL-3.0 allows a GPL-3.0 work to be linked with an AGPL-3.0 work, and the AGPL's rule about offering source to network users then applies to the combination. That is the same rule Find Evil wants for a hosted copy of Find Evil Core. It is not a conflict, and it is not a permissive license: these two libraries are not MIT or Apache.

The pins above are the source locations. They are public git tags, not copies stored in this repository.

## Hayabusa rules

Not vendored. `detections/vendor/` is gitignored. Operators clone [Yamato-Security/hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) themselves. The steps are in [detections/README.md](detections/README.md).

Upstream `LICENSE.md` is the Detection Rule License (DRL) 1.1. It allows use, copying, modification, distribution, and sale, and it requires attribution: keep the rule author, a link to the rule where practical, and a statement that the rules are under the DRL. If the rules are run on data, messages based on a match must still credit the rule author.

DRL 1.1 is not the AGPL. The rules cannot be copied into this repository and offered as AGPL code. Leaving them out of git avoids that problem. An operator who clones them, and a hosted service that shows Hayabusa hits, still has to keep the DRL attribution. That is a product obligation, not a defect in the AGPL grant for Find Evil Core itself.

## olefile

Not copied into git. `requirements.txt` pins `olefile==0.47`, and `backend/Dockerfile` installs it while building the image. It is the pure-Python OLE Compound File reader used for `*.automaticDestinations-ms` Jump Lists (DestList + embedded LNK streams).

Upstream is [decalage2/olefile](https://github.com/decalage2/olefile). PyPI and the project state **BSD-2-Clause** for 0.47. BSD-2-Clause may be included in an AGPL program. The library stays under its own license.

## Jump List AppIDs table

`backend/processor/parsers/shellitems/jump_lists/app_ids.py` is a static snapshot of well-known Windows Jump List AppID → application name mappings. It fills `unmapped.app_name` on both automatic and custom destinations records when the AppID is known. Keys are stored as lowercase 16-hex values (short upstream IDs are zero-padded).

Upstream source is [EricZimmerman/JumpList `AppIDs.txt`](https://github.com/EricZimmerman/JumpList/blob/fde58dd6b1f6082539d7e38f286241c1048ac31c/JumpList/Resources/AppIDs.txt) pinned to commit `fde58dd6b1f6082539d7e38f286241c1048ac31c` (2026-02-03) under the **MIT** license, Copyright (c) Eric R. Zimmerman ([license](https://github.com/EricZimmerman/JumpList/blob/fde58dd6b1f6082539d7e38f286241c1048ac31c/license)). MIT may be included in an AGPL program. Keep the source URL and copyright attribution in `app_ids.py` and `jump_lists/README.md`.

Permission notice (MIT):

```
The MIT License (MIT)

Copyright (c) Eric R. Zimmerman

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## ual.py

`backend/processor/parsers/UAL/ual.py` is the User Access Logging parser. Its header is a BSD 3-clause license, Copyright (c) 2021-2024, BriMor Labs, with the non-endorsement clause. The license text is in the file. BSD-3-Clause may be included in an AGPL program. Keep that copyright notice. The header also notes an edit in 2024.

## plaso win10-Amcache.hve (test fixture)

`backend/processor/parsers/amcache/testdata/win10-Amcache.hve` is a public registry hive from [log2timeline/plaso](https://github.com/log2timeline/plaso) at commit `34d63daad1beee52006f93de75ff17934700e3af` (`test_data/winreg/win10-Amcache.hve`). The plaso repository is **Apache-2.0**. SHA-256 of the committed file: `4e574ac939d423947701302bc35d9a0da0b669a5fb86dbf8157a46c6f38f2c6d`. It is used only as a real-hive parser test fixture. Find Evil Core does not vendor plaso's Amcache parser.

## ShellBags golden baseline (public hives)

`backend/processor/parsers/shellitems/shellbags/public_samples/` fetches two public registry hives at test time and commits golden JSONL used as a regression baseline. Hive binaries stay gitignored. Provenance is also in `public_samples/manifest.json`. The committed goldens are a one-time capture from the pre-YARP ShellBags CLI (#404); `regenerate-goldens` rewrites them from today's YARP-backed CLI and is not required to reinstall any retired hive package.

- [strozfriedberg/notatin](https://github.com/strozfriedberg/notatin) `test_data/win7_ntuser.dat` at commit `ae3a70611bc37b2ca04637671ceb14ccab9d5a87`. **Apache-2.0**. SHA-256 `5bfc046ffdcfb310e148d668cfb71c310ca7729ebad61ce034b7616eb5842dd9`.
- [EricZimmerman/Registry](https://github.com/EricZimmerman/Registry) `Registry.Test/Hives/UsrClassDeletedBags.dat` at commit `c58117814e1d313afa6390d8e054264cb68769fc`. **MIT**, Copyright (c) Eric R. Zimmerman. SHA-256 `8a649ddeff18e1d4b2f913794ab006c7d2d4e8c702bf32a545e3484324cf9abc`.

The committed golden JSONL is derived parser output from those public hives, used as a regression baseline. Apache-2.0 and MIT are compatible with the AGPL. Keep the source URLs, pins, and license names.

## pyvelociraptor and gRPC

Not copied into git. `requirements.txt` pins:

- `pyvelociraptor==0.1.14` — MIT ([Velocidex/pyvelociraptor](https://github.com/Velocidex/pyvelociraptor)), Python bindings for the Velociraptor server API
- `grpcio==1.86.0`, `grpcio-tools==1.86.0` — Apache-2.0
- `protobuf==7.36.2` — BSD-3-Clause

Find Evil Core uses the stubs shipped in pyvelociraptor and does not vendor Velociraptor (AGPL) itself. Calling the server API does not create a derived work of Velociraptor per upstream's stated position; counsel should still confirm. MIT, Apache-2.0, and BSD-3-Clause may be included in an AGPL program. Keep these version pins so recipients can obtain matching source.

## MemProcFS and LeechCore (memory worker image)

Not copied into git. `backend/memory/Dockerfile.worker` (and related Dockerfiles) download checksum-pinned Linux release tarballs from [ufrisk/MemProcFS releases](https://github.com/ufrisk/MemProcFS/releases) (**v5.19.6** / `20261213`) for **amd64 and arm64**. On arm64 the Python binding `vmmpyc.so` is rebuilt from the matching AGPL-3.0 [v5.19 source tag](https://github.com/ufrisk/MemProcFS/tree/v5.19), because the upstream aarch64 module links libpython3.7 and cannot load on Python 3.12. The worker uses the Python API (`vmmpyc.so` + `memprocfs.py`) without FUSE.

**Shipped engine files (every file in the worker image):**

| File / component | License |
| --- | --- |
| `vmm.so`, `vmmpyc.so`, `memprocfs.py` | AGPL-3.0 |
| `leechcore.so`, `libMSCompression.so` | GPL-3.0 |
| `libpdbcrust.so`, `libpdbcrust2.so` | Apache-2.0 or MIT |
| `info.db` | MemProcFS release data (offline offsets; Elastic Yara rows unused) |
| `LICENSE.txt`, `license_*.txt`, `license_info_all.txt` | Upstream notices |

Embedded/third-party bits named in upstream `license_info_all.txt` include LZ4 (BSD-2-Clause), Miniz (public domain), SQLite (public domain), and 0BSD contributions.

**Must not ship:** `leechcore_driver.so` (closed-source), `vmmyara.so` / `vmmyara2.so` while Yara is disabled, FUSE CLI, Windows Microsoft redistributables on Linux builds.

Full build-time inventory and operator notes: [`docs/memory/license-inventory.md`](docs/memory/license-inventory.md), [`docs/memory/operator.md`](docs/memory/operator.md). Spike background: [`docs/memory/spike.md`](docs/memory/spike.md).

Upstream states MemProcFS is **AGPL-3.0**; LeechCore and several helpers are **GPL-3.0**; `libpdbcrust` is **Apache-2.0 or MIT**. The closed-source `leechcore_driver.so` listed in upstream `license_info_all.txt` is **removed** during the image build and must never ship. Builtin FindEvil Yara rules that require **Elastic License 2.0** are disabled and never accepted.

`info.db` ships from the same release for offline type/symbol offsets. Microsoft PDB downloads (online mode) are never committed; they follow Microsoft symbol-server terms at the operator site.

## For counsel

These are not reasons to drop the AGPL. They are the points that should be read before publication.

1. **Contributor license.** The AGPL gives the public rights in the code Find Evil publishes. It does not give Find Evil the right to take an outside contributor's code and ship it under a different license in a paid edition. [CONTRIBUTING.md](CONTRIBUTING.md) has a placeholder for that agreement. It is marked for review and is not a finished contract.

2. **Find Evil's own hosted service.** The AGPL applies to whoever runs a modified copy over a network, including Find Evil, for the code that is actually AGPL. Paid features that are modifications of Find Evil Core are not private just because the copyright owner wrote them. A separate paid edition needs either a different license on code Find Evil owns, or a design that keeps those features outside the AGPL program. The contributor agreement is what makes outside patches usable in that edition. This file does not decide that structure.

3. **GPL-3.0 libraries.** yarp 1.0.33 and dfir-ntfs 1.1.20 are GPL-3.0, fetched at image build. Combination with AGPL version 3 is allowed: GPL-3.0 section 13 names the GNU Affero General Public License version 3. A container image that includes them should keep these pins so the corresponding source remains identifiable. The Find Evil Core LICENSE also offers "any later version" of the AGPL, which is how the AGPL text itself says to apply it. That "or later" does not change today's combination under version 3. A future AGPL would need its own look against these GPL-3.0 libraries, because section 13 names version 3. Counsel can strike "or any later version" from [LICENSE](LICENSE) and [README.md](README.md) if Find Evil wants version 3 only.

4. **Hayabusa attribution.** If the product shows a detection that came from a Hayabusa rule, DRL 1.1 asks for the rule author to remain on that message. Confirm the UI does that before relying on those rules in the hosted service.

5. **Shell Item notes and the shell-items README.** The notes are GFDL-1.3-or-later (no invariant sections) and must stay that way. The README in that folder claims Apache-2.0 without a LICENSE file, and the Python files have no copyright header. A later code change can correct the README and add a header if Find Evil owns that parser. This documentation change does not edit those files.

6. **MpEngineDb RC4 key constant.** Find Evil Core ships a fixed 256-byte RC4 key (Defender engine build 1.1.26100.4 / RVA `0xE31A10`) only in `backend/processor/parsers/defender/mpenginedb/known_keys.json`, with provenance naming the MIT-licensed publications that first documented it ([Protokol-7/mpenginedb_parser](https://github.com/Protokol-7/mpenginedb_parser), [rakeshrm/osquery-defender-extension](https://github.com/rakeshrm/osquery-defender-extension)). The decrypt/WAL code is a clean-room implementation of the published format; GPL DHParser and NOASSERTION ys-defender-history-parser are reference-only and are not copied. Confirm that publishing this interoperability constant in an AGPL tree is acceptable before the public open-source release.

7. **MemProcFS `info.db` and Elastic Yara.** The release `info.db` may contain Elastic Security Yara rows under Elastic License 2.0. Find Evil Core disables Yara and never passes `-license-accept-elastic-license-2.0`. Confirm that shipping the DB file while leaving those rows unused is acceptable, or require a stripped DB before the memory worker reaches Pilot.

8. **MemProcFS closed-source driver.** Upstream Linux tarballs include `leechcore_driver.so` (closed-source). The memory Dockerfile deletes it. Any future change that re-adds release files wholesale must keep that exclusion.

9. **The Sleuth Kit / pytsk3 / dfVFS / pyfsntfs.** Disk-image v1 does not depend on these. If a future roadmap item needs them, record license counsel sign-off in this file before adding pins (see [`docs/roadmap/disk-images.md`](docs/roadmap/disk-images.md)).

10. **dissect.archive (third-party AGPL).** Veeam support links Fox-IT's AGPL-3.0-or-later reader at runtime. That is compatible with Find Evil Core's AGPL-3.0-or-later release, but it is not Find Evil-owned code. A separate paid or closed edition cannot treat this dependency as proprietary without a different license from the copyright holder or a replacement reader (see #507). Keep the exact PyPI pin in `requirements.txt` and this notice when shipping images that include Veeam ingest.

## MpEngineDb known key (data only)

`known_keys.json` holds the key hex, engine-build id, source URLs/names, and an MIT notice. No third-party MpEngineDb source code is vendored under `backend/processor/parsers/defender/mpenginedb/`.

## dissect.archive, dissect.cstruct, and dissect.util (Veeam `.vbk` container)

Not copied into git. `requirements.txt` pins PyPI releases, and `backend/Dockerfile` installs them for Veeam full-backup ingest (#506):

- `dissect.archive==1.8` — VBK reader (`dissect.archive.vbk`). Upstream [`fox-it/dissect.archive`](https://github.com/fox-it/dissect.archive) states **AGPL-3.0-or-later** in `pyproject.toml` and `LICENSE`.
- `dissect.cstruct==4.7` — structural parsing helpers. **Apache-2.0** on PyPI.
- `dissect.util==3.24` — shared utilities. **Apache-2.0** on PyPI.

Find Evil Core uses dissect.archive only as a library to open backups read-only and stream inner disks into the existing disk-image pipeline. A future in-house VBK reader (#507) is intended to reduce reliance on this third-party AGPL component in paid or closed editions.
