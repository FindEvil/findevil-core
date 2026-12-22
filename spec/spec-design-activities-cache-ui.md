---
title: Activities cache search UI
version: 1.0
date_created: 2026-09-14
last_updated: 2026-09-14
owner: Frontend
tags: [design, search, activities-cache, ocsf, identity]
---

# Activities cache search UI

v1 search and identity display for the `activities_cache` artifact area. Collection, Parse, and OCSF emission are specified in [`spec-architecture-activities-cache.md`](spec-architecture-activities-cache.md).

## Requirements

- **REQ-UI-001**: `artifacts.tsx` MUST register `activities_cache` with display name **Activities cache**.
- **REQ-UI-002**: `formatters/index.ts` MUST register a formatter for `activities_cache`.
- **REQ-UI-003**: The formatter MUST distinguish kinds using `unmapped.record_kind`: App engagement, Content opened, Clipboard, Other.
- **REQ-UI-004**: App engagement summary MUST include `process.name` or `unmapped.app_display_name`.
- **REQ-UI-005**: Content opened summary MUST include `file.path` or `file.name`.
- **REQ-UI-006**: Clipboard summary MUST include clipboard text (`unmapped.clipboard_text`), truncated if long.
- **REQ-UI-007**: Summaries SHOULD show synced vs on-host (`unmapped.on_host === false` → “synced”).
- **REQ-UI-008**: `parse-kpi-format.ts` MUST alias `activities_cache` and `activities_cache2es` to area `activities_cache`.
- **REQ-UI-009**: Identity `eventSummary` MUST summarize Activities cache rows (not fall back to the generic “Activity” label).
- **REQ-UI-010**: Organization and case timeline index allowlists MUST include `activities_cache`.

## Out of scope (v1)

Dedicated Activities cache module page, detections UI.
