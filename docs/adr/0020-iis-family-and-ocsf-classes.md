# IIS logs use family `iis` with HTTP Activity and Network Activity for HTTPERR

**IIS** evidence (W3C Extended, IIS native, NCSA Common, and HTTP.sys HTTPERR) gets its own Elasticsearch index and Sigma Log source id **`iis`**, separate from browser databases and EVTX. One row is one logged request or HTTP.sys error event. Access-shaped rows map to OCSF **HTTP Activity** (`class_uid` 4002) with `activity_id` from the HTTP method, matching ADR-0009 (one category → one index) and ADR-0010 (Sigma fields target OCSF paths).

HTTP.sys **HTTPERR** rows that include a method or status also use HTTP Activity 4002 with `unmapped.record_kind = httperr`. Rows with neither (for example `Timer_ConnectionIdle` and a `-` request line) map to **Network Activity** 4001 with `activity_id` 4 Fail. IIS FTP/SMTP W3C variants and central binary **`.ibl`** logs are detected and reported unsupported with zero records.

**Considered options:** reuse `browser_activity`; a custom non-OCSF envelope; fold request-less HTTPERR into the same class as access rows without a Network Activity split.
