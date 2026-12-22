# EDR agent connectivity display

Analyst-facing **Agent Status** / host header connectivity is derived from the last
EDR inventory sync, not from evidence pipeline state (`Pending`, `Ready for Analysis`,
etc.). See `spec/spec-design-system-management-table.md` for the Systems table split.

## Stored fields (`System.system_metadata`)

| Field | Source | Values |
| --- | --- | --- |
| `edr_online_state` | Falcon online-state API; SentinelOne network/agent mapping | `online`, `offline`, `unknown`, `decommissioned` (S1) |
| `edr_status` | Title-case label written at sync (fallback) | `Online`, `Offline`, `Unknown`, `Decommissioned` |
| `last_edr_sync` | Vendor `last_seen` at sync time | ISO 8601 UTC |

Sync implementations: `crowdstrike_sync.py`, `sentinelone_sync.py`.

## Display rules

Implemented in `backend/processor/edr_connectivity.py` and
`frontend/findevilanalyzer/lib/edr-connectivity.ts` (kept in sync).

| Vendor `edr_online_state` | `last_edr_sync` within 24h | `agent_status_label` |
| --- | --- | --- |
| `offline` | yes or no | **Offline** |
| `decommissioned` | yes or no | **Decommissioned** |
| `unknown` | yes | **Unknown** |
| `unknown` | stale / missing | **Unknown (stale sync)** |
| `online` | yes | **Online** |
| `online` | stale / missing | **Unknown (stale sync)** |

**Staleness** defaults to **24 hours** after `last_edr_sync` (Gate 1 #576). Missing or
unparseable `last_edr_sync` on an EDR-managed host is treated as stale.

The API exposes `agent_status` and `agent_status_label` on `SystemSerializer`; the host
sidebar prefers `agent_status_label` when present and falls back to the same rules
client-side for table row placeholders.