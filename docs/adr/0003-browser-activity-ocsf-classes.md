# Browser activity uses HTTP Activity for URL-shaped records, File System Activity for Downloads

Indexed **Browser activity** mixes URL loads, search-engine queries, cookies, saved logins, session tabs, media playbacks, and file downloads from browser Artifacts. We map Visits, Typed searches, Cookies, Saved logins, Session tabs, and Media playbacks to OCSF HTTP Activity (`class_uid` 4002, Get) and Downloads to File System Activity (`class_uid` 1001, Create) so detections and search can filter by class, instead of stuffing every row into HTTP Activity or a custom unmapped envelope. Changing these classes later would rewrite the `browser_activity` index and break queries. Passwords and encrypted cookie blobs are never mapped.

**Considered options:** all HTTP Activity; all Network Activity; thin OCSF envelope with fields only in `unmapped`.
