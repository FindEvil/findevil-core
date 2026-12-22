# SRUM rows map to Process Activity (Other) with fields under unmapped.srum

Indexed **SRUM** rows are hourly aggregates (network usage, app resource usage, network connectivity), not discrete process launches. We map every row to OCSF Process Activity (`class_uid` 1007) with `activity_id` 99 (Other): the resolved app path/package becomes `process.name` / `process.file.path`, the user SID becomes `actor.user.uid`, and all SRUM-specific counters and IDs (`srum_table`, byte/cycle fields, `db_state`, raw IDs, etc.) live under `unmapped.srum.*` so detections follow ADR 0010 OCSF paths without inventing a custom class. Changing this class later would rewrite the `srum` index.

We preferred 1007/99 over Device Inventory Info (5001) even though the grill floated 5001 for “non-event” artifacts: every SRUM row is still about an app and a user SID, and Process Activity already carries those as `process` / `actor` (same shape as activities_cache and console history), with `activity_id` 99 matching UAL’s aggregate “Other” pattern. 5001 would force app/SID into `unmapped` or non-standard fields and weaken detection filters on process and actor paths.

**Considered options:** Network Activity per table; Device Inventory Info (5001) for non-event inventory; thin OCSF envelope with no process/actor objects.
