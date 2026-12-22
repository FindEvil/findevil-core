# ShimCache (AppCompatCache) decoder

Pure-Python decoder for the Windows **Application Compatibility Cache**
(AppCompatCache / ShimCache) registry value, plus RegistryParser wiring
that indexes SYSTEM-hive entries into the reserved ``shimcache`` index.

- **Decoder** (`decoder.py`): bytes in → records + counters out.
- **Hive fetch** (`hive.py`): one small function reads
  `ControlSetNNN\Control\Session Manager\AppCompatCache\AppCompatCache`
  for every ControlSet (so #358 can swap the reader later).
- **Documents** (`extract.py`) / **mapping** (`indexing.py`): OCSF File
  Query docs and ES helpers used by `RegistryParser` for SYSTEM hives.

## Semantics (read before trusting a timeline)

- **On Windows 10 / 11, presence means the file existed on the system, not that it ran.**
  `executed` is always null for the Win10 layout.
- **`last_modified` is the file's last-modified time** (NTFS
  `$STANDARD_INFORMATION`), **not a run time / execution time.**
- **Order is the useful signal:** `position` 0 is the most-recent cache
  slot; preserve it exactly. Entries are flushed to the hive on
  shutdown/reboot, so a live system's newest entries may exist only in
  memory.

## Registry location

```
HKLM\SYSTEM\ControlSetNNN\Control\Session Manager\AppCompatCache\AppCompatCache
```

(XP / 2003 used `AppCompatibility` under Session Manager — those layouts
are **out of scope** here and surface as `unsupported_layout`.)

## In-scope layouts

| Layout id   | Systems                         | Executed flag                          |
| ----------- | ------------------------------- | -------------------------------------- |
| `win7_x86`  | Windows 7 / 2008 R2 (32-bit)    | bool from insertion flags bit `0x2`    |
| `win7_x64`  | Windows 7 / 2008 R2 (64-bit)    | bool from insertion flags bit `0x2`    |
| `win80`     | Windows 8.0                     | bool from insertion flags bit `0x2`    |
| `win81`     | Windows 8.1                     | bool from insertion flags bit `0x2`    |
| `win10`     | Windows 10 / 11 (header 48 or 52) | **always null**                      |

Empty Win7 / Win8 headers that cannot be typed further may report `win7`
or `win8` until an entry reveals the variant.

XP / 2003 / Vista and unknown headers increment `unsupported_layout` and
are never silently dropped.

## Record fields

| Field           | Meaning |
| --------------- | ------- |
| `position`      | 0-based order in the cache (most-recent-first) |
| `path`          | Path exactly as stored (UTF-16LE decoded; often includes `\??\`) |
| `last_modified` | File modified FILETIME as UTC `datetime`, or `null` when zero |
| `executed`      | Insert/executed flag where the layout has one; else `null` |
| `layout`        | Detected layout id (see table) |

## Counters

Decoder counters (never raised out of the decoder):

| Counter                 | When |
| ----------------------- | ---- |
| `entries_decoded`       | Successfully parsed entries |
| `unsupported_layout`    | XP / 2003 / Vista / unknown header |
| `truncated_or_corrupt` | Zero-length value, truncated header/entry, or corrupt entry; **good entries before the failure are kept** |

Parse-result counters (RegistryParser, prefixed `shimcache_`): entries decoded,
control sets decoded, `unsupported_layout`, `truncated_or_corrupt`, plus
`shimcache_errors` / `shimcache_skipped_truncated`. ShimCache problems never
fail the registry parse.

## License / clean-room

This decoder is written **clean-room from published format documentation
only**. **No community parser code** (including GPL or unlicensed
ShimCache tools) was copied or ported. A published tool may be used only
as an outside oracle for entry counts — never as a source of code.

## Format sources

1. Mandiant (Andrew Davis), *Leveraging the Application Compatibility
   Cache in Forensic Investigations* (2012 whitepaper).
2. libyal **winreg-kb**, “Application compatibility cache” notes:
   https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Application-compatibility-cache.html

## API

```python
from processor.parsers.shimcache import decode_appcompat_cache

result = decode_appcompat_cache(raw_value_bytes)
for entry in result.entries:
    print(entry.position, entry.path, entry.last_modified, entry.executed)
print(result.layout, result.counters)
```
