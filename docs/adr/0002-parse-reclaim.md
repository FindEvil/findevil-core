# Parse reclaim is Postgres-backed, not Celery-inspect

A Parse can sit `PARSING` with no worker after a crash, OOM, or Redis recreate. We treat **ProcessedFile in Postgres as the source of truth**: a liveness heartbeat while `parse()` runs, reclaim of quiet rows about every minute, and deterministic `$MFT` Elasticsearch ids so a retry upserts the file listing instead of duplicating it. Operator `retry_failed_parses` is backup, not the happy path.

Host HTTP GETs (`/api/systems/{id}/`, acquisition job list/detail, parsing progress) must not enqueue reclaim. Celery `.delay()` can block on a down broker and would hide Host information in the sidebar. Those reads only roll up parse status in Postgres. Reclaim stays on the minute beat (and operator retry).

**Considered options:** wall-clock stale-to-FAILED only; Celery inspect for “is the task alive”; delete-by-query before re-parse. Heartbeat + generation + upsert ids survive a missing broker and a live multi-minute `$MFT` dump.
