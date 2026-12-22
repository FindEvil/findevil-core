# Amcache parser (decoder)

Pure-Python decoder for Windows `Amcache.hve`. Tickets 1–2 of 3 (#393/#394):
hive-access interface, YARP adapter, fake-hive and real-hive tests, OCSF
docs/catalog/samples, and `RegistryParser` wiring into the `amcache` index.
Hunt-tool and acquisition updates are ticket 3 (#395).

## What Amcache is (and is not)

**On Windows 10/11 an Amcache entry means the file was inventoried, not that it ran.**

- The event time (`time` / `@timestamp`) is the **registry key last-write** for
  that entry — when Application Experience / inventory last wrote the key. It is
  **not** a process run time.
- `LinkDate` is the PE compile/link time and **can be forged**.
- For large files, Amcache stores a SHA-1 of only the first **31,457,280 bytes**
  (~30 MiB), as documented in ANSSI's 2019 AmCache analysis (DFIR Summit). When
  `file.size` is above that cutoff the decoder sets
  `unmapped.sha1_partial_file = true`. VirusTotal full-file SHA-1 may not match.
- Never call Amcache times "execution", "first run", or "first seen" in field
  names, docs, or UI copy.

## Formats covered

| Format | File entries | Program entries |
| ------ | ------------ | --------------- |
| Inventory (Win10+) | `Root\InventoryApplicationFile` | `Root\InventoryApplication` |
| Legacy (Win8 / Server 2012 R2 era) | `Root\File\<volume>\<entry>` | `Root\Programs\<id>` |

Both formats are decoded when both exist in one hive (no cross-format dedupe).
Each document carries `unmapped.format` ∈ {`inventory`, `legacy`} and
`unmapped.entry_kind`.

Out of scope for v1: `InventoryDriverBinary`, shortcuts, devices/USB,
`DeviceCensus`, Office keys, `Orphan`, and Win7 `RecentFileCache.bcf`.

## Sources (implemented from published docs)

- ANSSI, *Analysis of the AmCache*, DFIR Summit 2019 (formats, SHA-1 partial-hash
  cutoff, Win10+ inventory semantics).
- Yogesh Khatri, Amcache write-ups (2013+) for legacy `File` / `Programs` layout.
- Microsoft, Windows diagnostic / Inventory event field documentation for
  `InventoryApplication*` value names.

**Licensing note:** plaso (`plaso/parsers/winreg_plugins/amcache.py`, Apache-2.0),
Eric Zimmerman's AmcacheParser (MIT), and `frnsc-amcache` (MIT) are used only as
**outside oracles** and published field-map references. This decoder is original
code over the in-house hive interface; no third-party Amcache parser is vendored
or depended on.

## Hive interface

```text
open_key(path) -> key | None
list_subkeys(key) -> iterable[(name, key)]
read_values(key) -> {name: data}
key_last_write(key) -> datetime | None
key_path(key) -> str
```

- `FakeHive` — in-memory hive for unit tests (built from published layouts,
  independent of the decoder).
- `YarpHiveAdapter` — wraps today's open YARP hive (`find_key` / `subkeys` /
  `value` / `last_written_timestamp`). No new dependencies.

## SHA-1 / FileId handling

1. Keep the raw string in `unmapped.file_id_raw`.
2. Strip a leading `0000` **only** when exactly 40 hex characters remain.
3. Store the result lowercase in `file.hashes[{algorithm_id: 2, algorithm: "SHA-1", value}]`.
4. Empty, odd-length, or non-hex → no hash, raw kept, `amcache_bad_file_id` +1.
5. Bare 40-hex without prefix is kept as-is.

## Record shape (OCSF 1.7.0)

- File → **File Query (5007)** with `query_result_id` 1 (Exists).
- Program → **Software Inventory Info (5020)** with activity Collect (2).
- Common: `device.name` / `device.hostname`, `time`, `@timestamp`, `type: "amcache"`,
  `case_name`, `system_name`, `source_path`, `hive_source`, `recovered_from_logs`.
- Dict key order: OCSF class fields → `file`/`package` → `device` → time → `unmapped`
  (so SHA-1 and path sit early in `search_blob`).

### Legacy value names (A6)

Used only where plaso's published value map and ANSSI agree:

| Value | Meaning |
| ----- | ------- |
| `0` | product / program name |
| `1` | company / version (context-dependent: File vs Programs) |
| `5` | file version |
| `6` | size (File) / entry type (Programs) |
| `c` | description |
| `15` | full path |
| `100` | ProgramId |
| `101` | FileId (SHA-1) |
| `f` | `unmapped.link_date` (POSIX epoch seconds → ISO; PE link time) |
| `11` / `12` / `17` | `unmapped.legacy_time_11` / `_12` / `_17` (FILETIME → ISO) |

Published sources describe `11` as file last-modification, `12` as file creation,
and `17` as an entry write FILETIME. None of these become OCSF `time`, and none
are named `first_run` / `executed` / `first_seen`.

`UserSid` on InventoryApplication → `unmapped.user_sid` (A9).

Legacy Programs value `a` is **not** mapped. A6 / Q8 do not authorize that
value, and this ticket only names `install_date` from Inventory `InstallDate`
when that string is present.

## Usage

```python
from processor.parsers.amcache import FakeHive, YarpHiveAdapter, decode_amcache

docs, counters = decode_amcache(
    FakeHive(),  # or YarpHiveAdapter(open_hive)
    case_name="contoso",
    system_name="WS-01",
)
```

`RegistryParser` runs this automatically for `Amcache.hve` (non-truncated path),
streams docs into the `amcache` index with deterministic `_id`s, and adds
`amcache_*` counters to `parsed_data`. Raw cells still go to `registry`.

## Tests and validation

```bash
# Unit tests (fake hive)
cd backend && python manage.py test processor.parsers.amcache.test_amcache

# Real-hive + wiring (committed win10 never skips; fetch others first)
python backend/processor/parsers/amcache/scripts/fetch_samples.py
cd backend && python manage.py test processor.parsers.amcache.test_amcache_real_hives

# OCSF samples
cd backend/processor/parsers/amcache
python validate_amcache_ocsf.py --no-api
```

## Package layout

| Path | Role |
| ---- | ---- |
| `hive.py` | Interface, FakeHive, YarpHiveAdapter |
| `decoder.py` | Format walk + OCSF document builder + counters |
| `indexing.py` | Deterministic `_id` + `amcache` ES mapping |
| `testdata/` | Committed plaso win10 hive + manifest for fetched samples |
| `scripts/fetch_samples.py` | Download/verify public samples into gitignored cache |
| `OCSF_SCHEMA.md` / `ocsf_catalog.yaml` | Field inventory |
| `samples/` | Synthetic OCSF examples (`contoso` / `WS-01` only) |
| `validate_amcache_ocsf.py` | Offline/API OCSF validation |
| `test_amcache.py` | Fake-hive unit tests |
| `test_amcache_real_hives.py` | Real-hive counts, hunt contract, RegistryParser wiring |
