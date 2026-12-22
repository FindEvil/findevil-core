# SentinelOne threats / alerts / activities → OCSF

Indexed documents use **Detection Finding** (`class_uid` 2004). See ADR 0017
(including the Activities addendum for #469).

| Field | Source |
| --- | --- |
| `finding_info.uid` / `title` | SentinelOne threat/alert id and name, or activity type name |
| `metadata.product.name` | `SentinelOne` |
| `device.name` | Agent computer name |
| `file` / `evidences` | File path + hashes when present (threats/alerts) |
| `unmapped.edr_agent_id` | Agent id for System linking |
| `unmapped.system_linked` | True when a matching System exists |
| `unmapped.item_kind` | `threat`, `alert`, or `activity` |
| `unmapped.activity_type_id` / `activity_type_name` | Activities only |
| `case_name` | Organization ES case name (tenant scope) |

Activity vendor `primaryDescription` / `secondaryDescription` are **not** mapped
(they can contain usernames and IPs).
