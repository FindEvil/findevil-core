# Velociraptor connector may write, only through a separate gated path

ADR 0015 and the Velociraptor runbook described a **read-only by construction**
import path. Starting (and cancelling) collections from Find Evil Core needs
`collect_client` / `cancel_flow`, which require the Velociraptor `investigator`
role. Hunts and other mutations remain explicitly out of scope.

**Decision.** (1) `queries.py` and its forbidden-token test stay as they are; the
**read allowlist is not loosened** (a later ticket may add exactly two read-only
plugins, `hunts` and `hunt_flows`, with an exact-set test). (2) New
`queries_write.py`: `WRITE_QUERIES` = `collect_client` and `cancel_flow` only;
`PROBE_QUERIES` = `self_user` (`SELECT user(user=whoami()) …`) and
`artifact_defs` (reads). (3) Only `client.run_write()` can send a write; it
raises unless handed a `CapabilityGrant` that
`require_start_collections(integration)` returns from the cached capability.
`run_query` cannot send write or probe names. (4) `cancel_flow` only for a
`(client_id, flow_id)` found in Find Evil Core's own acquisition job table. (5) No
`hunt`, `hunt_update`, `label`, `execve`, `upload`, `http_client`,
`artifact_set`, notebooks, or free-form VQL, ever, enforced by a test on the
write module.

**Consequences.** The runbook wording becomes "read-only unless the API client
has investigator rights and a person or an enabled rule starts a collection".
One key per organization. The key file is never logged, shown, committed,
returned by an API, put in audit rows, error text, Celery arguments, or
screenshots. Missing write permission must not pause agent/alert sync.

Considered options: loosen `ALLOWED_QUERIES` to include writes (rejected — keeps
the read allowlist honest); free-form VQL for collections (rejected — injection
and over-broad power).
