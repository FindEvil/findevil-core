# Shared Elasticsearch artifact indices and copy-out case archive

## Context

Find Evil Forensics indexes parsed artifacts into **one physical index per artifact family** shared by all engagements (`mft`, `evtx-v2` with alias `evtx`, and others). Tenant scope is carried on each document (`case_name`, `system_name`) and exposed through **filtered aliases** `case_<name>` and `system_<name>`.

Prod runs a multi-node cluster with nightly S3 snapshots ([ADR 0021](0021-aws-prod-terraform-and-ecr.md), #665). Disk growth is dominated by a few large indices (EVTX, MFT). Operators need to **remove closed engagements from hot storage** without losing recoverability.

## Decision

- Keep the shared-index + filtered-alias layout. **Do not** rewrite parsers to per-case physical indices in #659 T6.
- Archive a closed case by **reindexing that case’s documents** from each shared index into temporary per-case archive indices, **snapshotting** those indices to the S3 repository, **verifying per-index counts**, and only then issuing `delete_by_query` on the live shared indices (plus `forcemerge` with `only_expunge_deletes`).
- Record each successful archive in Postgres (`CaseElasticsearchArchive`) with snapshot name and counts.
- Restore by snapshot + reindex back into shared indices (stable `_id`, idempotent), recreate aliases, then drop temporary archive indices.
- Mapping upgrades on hot indices use a **new physical index + alias swap** (`es_reindex_swap`); old physical indices are retained for a manual retention window.

## Alternatives considered

| Approach | Why not chosen |
| --- | --- |
| Snapshot whole shared index and restore subset | ES snapshot/restore is per index; shared indices cannot be split by `case_name` on restore. |
| Per-case physical indices (rewrite parsers) | Large cross-cutting change; explicitly out of scope for #659 T6. |
| Delete from live without copy | Violates “never lose case data”; no point-in-time artifact for that case. |

## Consequences

- Archive/restore management commands and S3 snapshot credentials are required in prod.
- Copy-out + verify adds time and temporary disk for large cases; acceptable tradeoff for safety.
- Re-parse of completed files may duplicate ES documents unless operators purge per-system artifact docs first (`retry_failed_parses --purge-indexed-docs`).

## Related

- Parent program: GitHub issue #659; ticket #667.
- Runbook: [docs/aws-prod/case-archive.md](../aws-prod/case-archive.md).