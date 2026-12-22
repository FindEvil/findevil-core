---
title: Browser activity search UI
version: 1.0
date_created: 2026-09-14
last_updated: 2026-09-14
owner: Frontend
tags: [design, search, browser-activity, ocsf]
---

# Browser activity search UI

v1 search display for the `browser_activity` artifact area. Collection, Parse, and OCSF emission are specified in [`spec-architecture-browser-activity.md`](spec-architecture-browser-activity.md).

## Requirements

- **REQ-UI-001**: `artifacts.tsx` MUST register `browser_activity` with display name **Browser activity**.
- **REQ-UI-002**: `formatters/index.ts` MUST register a formatter for `browser_activity`.
- **REQ-UI-003**: The formatter MUST distinguish **Visit**, **Download**, **Typed search**, **Cookie**, **Saved login**, **Session tab**, and **Media playback** using `unmapped.record_kind`.
- **REQ-UI-004**: Visit summary MUST include the URL (`http_request.url.url`) and visit-type (`unmapped.visit_type`).
- **REQ-UI-005**: Download summary MUST include the target file name or path (`file.path` / `file.name`) and download state (`unmapped.download_state`).
- **REQ-UI-006**: Typed search summary MUST include the query (`unmapped.query`).
- **REQ-UI-007**: Summaries SHOULD show `unmapped.browser_product` when present.
- **REQ-UI-008**: `parse-kpi-format.ts` MUST alias `browser_activity` and `browser_activity2es` to area `browser_activity`.
- **REQ-UI-009**: Cookie summary MUST include cookie name and host.
- **REQ-UI-010**: Saved login summary MUST include username when present and the origin URL.
- **REQ-UI-011**: Session tab and Media playback summaries MUST include the URL.

## Out of scope (v1)

Dedicated Browser activity module page, detections UI, Identity linking.
