# Browser activity OCSF schema

Indexed records from Chromium History / Archived History / Cookies / Login Data / Media History / SNSS session files, Firefox `places.sqlite` / `cookies.sqlite` / `logins.json` / sessionstore, Safari `History.db` / `Cookies.binarycookies`, and IE/Edge WebCache.

OCSF **1.7.0**. Class split: [ADR-0003](../../../../docs/adr/0003-browser-activity-ocsf-classes.md).

| Record | `unmapped.record_kind` | class_uid | activity_id | type_uid | category_uid |
|--------|------------------------|-----------|-------------|----------|--------------|
| Visit | `visit` | 4002 HTTP Activity | 4 Get | 400204 | 4 |
| Typed search | `typed_search` | 4002 HTTP Activity | 4 Get | 400204 | 4 |
| Cookie | `cookie` | 4002 HTTP Activity | 4 Get | 400204 | 4 |
| Saved login | `saved_login` | 4002 HTTP Activity | 4 Get | 400204 | 4 |
| Session tab | `session_tab` | 4002 HTTP Activity | 4 Get | 400204 | 4 |
| Media playback | `media_playback` | 4002 HTTP Activity | 4 Get | 400204 | 4 |
| Download | `download` | 1001 File System Activity | 1 Create | 100101 | 1 |

`severity_id` is 1. `time` is Unix milliseconds UTC.

## Objects

| Path | Used when |
|------|-----------|
| `http_request.url.url` | Visit, Typed search, Cookie, Saved login, Session tab, Media playback |
| `http_request.url.hostname` / `path` / `scheme` | When URL parses |
| `file.path` / `file.name` / `file.size` | Download |
| `actor.user.name` | OS account from evidence path |
| `device.name` | Host / system name (uploader may fill) |

## unmapped

| Path | Meaning |
|------|---------|
| `record_kind` | `visit` / `download` / `typed_search` / `cookie` / `saved_login` / `session_tab` / `media_playback` |
| `browser_engine` | `chromium` / `firefox` / `safari` / `webcache` |
| `browser_product` | chrome, edge, brave, firefox, safari, … |
| `browser_profile` | Default, Profile 1, Firefox profile folder |
| `visit_type` | typed, link, auto_subframe, … |
| `download_state` | in_progress, complete, cancelled, interrupted, unknown |
| `query` | Typed search terms |
| `url` | Download source URL |
| `title` | Visit page title |
| `cookie_name` / `cookie_host` / `cookie_path` | Cookie identity |
| `cookie_value` | Plaintext cookie value (capped); omitted when encrypted |
| `value_encrypted` | Encrypted cookie blob was present and omitted |
| `username` | Saved-login username (never a password) |
| `password_present` | Password blob existed; value is never indexed |
| `watch_time_s` | Media History watch time in seconds |
| `http_only` / `secure` | Cookie flags |
| `source_path` | Evidence path of the database |

## Timestamps

- Chromium: WebKit µs since 1601-01-01
- Firefox: µs since Unix epoch
- Safari: seconds since 2001-01-01
- WebCache: FILETIME
