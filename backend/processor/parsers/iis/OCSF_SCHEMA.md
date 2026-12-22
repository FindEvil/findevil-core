# IIS family → OCSF 1.7.0

Microsoft IIS **W3C Extended**, **IIS Log File Format**, and **NCSA Common** access rows map to **HTTP Activity** (`class_uid` 4002) with `unmapped.record_kind = access`. HTTP.sys **HTTPERR** rows use `record_kind = httperr`: HTTP Activity when a method or status is present, otherwise **Network Activity** (`class_uid` 4001, `activity_id` 4 Fail).

## Classes

| OCSF | Value |
| --- | --- |
| HTTP Activity | `class_uid` 4002 |
| Network Activity (request-less HTTPERR) | `class_uid` 4001, `activity_id` 4 Fail |
| `activity_id` (HTTP) | From method (GET 3, POST 6, …; other verbs 99 + `activity_name`) |
| `category_uid` | 4 |
| `severity_id` | 1 Informational |
| `status_id` | 1 when response code &lt; 400 else 2 (HTTP-level only) |

## Field mapping (W3C names; IIS/NCSA/HTTPERR map the same concepts)

| Source field | OCSF path |
| --- | --- |
| `date` + `time` (W3C/HTTPERR UTC) | `time`, `metadata.original_time`, `end_time`; `start_time` = `time` − `time-taken` when present |
| NCSA stamp with offset | `time` in UTC honoring the offset; original stamp in `metadata.original_time` |
| IIS native date/time | Assumed UTC for `time` with `unmapped.iis.time_basis = local_unknown_offset` and a parse-stats warning |
| `c-ip` / `c-port` | `src_endpoint.ip` / `.port` (IPv6 zone → `unmapped.iis.c_ip_zone`) |
| `s-ip` / `s-port` | `dst_endpoint.ip` / `.port` |
| `s-sitename` | `dst_endpoint.svc_name`; `unmapped.iis.site_id` when `W3SVC{n}` |
| `s-computername` | `device.hostname` |
| `cs-method` | `http_request.http_method` |
| `cs-uri-stem` / `cs-uri-query` / HTTPERR `cs-uri` | `http_request.url.path` / `.query_string` (verbatim) |
| `cs-host` | `http_request.url.hostname` |
| `cs-username` | `actor.user.name` / `.domain` |
| `cs(User-Agent)` | `http_request.user_agent` (`+` → space); raw in `unmapped.iis.user_agent_raw` |
| `cs(Referer)` | `http_request.referrer` |
| `cs(Cookie)` | `http_request.http_headers[{name:Cookie}]` and `unmapped.iis.cs_cookie` |
| `cs-version` | `http_request.version` |
| `sc-status` | `http_response.code`, `status_code`, `status_id` |
| `sc-substatus` / `sc-win32-status` | `unmapped.iis.sc_substatus` / `.sc_win32_status` |
| `sc-bytes` / `cs-bytes` | `http_response.length` / `http_request.length` |
| `time-taken` | `http_response.latency` (ms) |
| HTTPERR `s-reason` / `s-queuename` / `s-siteid` | `status_detail` + `unmapped.iis.s_reason` / `.s_queuename` / `.s_siteid` |
| X-Forwarded-For (custom) | `http_request.x_forwarded_for` |
| Other custom columns | `unmapped.iis.custom.<name>` |
| Whole line | `raw_data` |

`-` in the log means the attribute is omitted. Document `_id` is `hashed_document_id(case, system, file identity, byte offset)`.

`metadata.log_format` is `W3C`, `HTTPERR`, `IIS`, or `NCSA`.

## UNVERIFIED

- Whether every IIS 7+ deployment logs `cs-host` by default.
- Central vs site log rollover filenames in every collector transport.
- Exact WebDAV verb numeric `activity_id` values beyond those in OCSF 1.7.0 docs.
- Whether every HTTPERR deployment includes `s-queuename` / stream id columns.
