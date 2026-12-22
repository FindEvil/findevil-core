# Registry recovery specification

## Overview

Maximize Windows registry data recovery across EDR acquisition and offline triage by collecting hives with sibling transaction logs and RegBack copies, staging EDR artifacts into `raw/`, running YARP's full recovery pipeline, and merging supplemental RegBack records when they add keys absent from the primary hive.

## Hive source taxonomy

| `hive_source` | Meaning |
|---------------|---------|
| `primary` | Live hive under `config\{HIVE}` |
| `regback` | Full parse of `config\RegBack\{HIVE}` when primary yielded zero records |
| `old` | Full parse of `{HIVE}.OLD` when primary yielded zero records (after RegBack attempt) |
| `regback_supplemental` | RegBack parse filtered to records not present in primary |
| `old_supplemental` | `.OLD` parse filtered to records not present in primary |

## Recovery fields (Elasticsearch `registry` index)

| Field | Type | Description |
|-------|------|-------------|
| `hive_source` | keyword | Source taxonomy value above |
| `recovered_from_logs` | boolean | `recover_auto` replayed transaction logs |
| `truncated_scan` | boolean | Linear `RegistryHiveTruncated.scan()` was used |
| `source_path` | keyword | Path relative to `raw/` job folder |
| `is_deleted` | boolean | Always set (`false` for active keys/values) |

## Supplemental dedup key

Records are considered duplicates when all of the following match between primary and backup:

```
(type, key_path, value_name, is_deleted)
```

Only non-duplicate backup records are indexed with `hive_source` ending in `_supplemental`.

## Acquisition profile: `windows_full_triage`

Per hive (`SOFTWARE`, `SYSTEM`, `SAM`, `SECURITY`):

- Primary: `C:\Windows\System32\config\{HIVE}`
- Logs: `...\{HIVE}.LOG`, `...\{HIVE}.LOG1`, `...\{HIVE}.LOG2` (supporting; not parsed standalone)
- RegBack: `C:\Windows\System32\config\RegBack\{HIVE}`
- Optional: `...\{HIVE}.OLD`

Transaction log artifacts use notes indicating they are supporting files for registry parse.

## EDR staging layout

After a successful Falcon acquisition job, artifacts copy into:

```
{MEDIA_ROOT}/{org}/{system}/raw/job_{job_id}_{timestamp}/Content/C/Windows/System32/config/...
```

Remote paths normalize `C:\` or `\\?\C:\` to `Content/C/`. RegBack paths preserve `RegBack/` segment. Staging triggers `scan_and_parse_system_task`.

Job summary fields: `raw_folder`, `staging_status`, `parse_task_id`.

## Parse orchestration

1. Scanner discovers registry hives in `raw/` (not `.LOG`/`.LOG1`/`.LOG2`).
2. Discoveries group by hive basename (`SOFTWARE`, etc.).
3. Primary hive dispatches first; RegBack/`.OLD` skipped from initial batch.
4. `registry_supplemental_task` runs after primary completes:
   - Primary `records_processed == 0` → full backup parse (`regback` then `old`).
   - Primary succeeded and backup exists → supplemental deduped parse.

Primary parse stores dedup signatures under `{media}/.registry_sigs/{processed_file_id}.json.gz`.

## Security

- Staging copies only files from the job's `SystemAcquisition` rows.
- Reject path traversal in remote→relative mapping.
- Signature files live under system media folder, not web-accessible.

## Out of scope

- OCSF mapping for registry hive records
- `RegistryCarve` disk carving
- Per-user `NTUSER.DAT` Falcon collection (future profile)

## Related specifications

- [`spec-architecture-identity-module.md`](spec-architecture-identity-module.md) — requires extracting ProfileList, SAM, NTUSER ownership, and Terminal Server Client / Terminal Server RDP keys from recovered hives into the Identity graph (beyond hive-type classification)
- [`spec-api-identity.openapi.yaml`](spec-api-identity.openapi.yaml)
