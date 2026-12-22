# IIS web server logs

Find Evil Core parses Microsoft IIS **W3C Extended** access logs, **HTTPERR** (HTTP.sys), **IIS Log File Format**, and **NCSA Common** into the **`iis`** Elasticsearch index. Central binary **`.ibl`** files route to the parser and finish with an unsupported-format status and zero records (decoding is out of scope).

| Path | Role |
| --- | --- |
| `iis.yaml` | Scanner basename regex → `iis2es` |
| `iis_routing.py` | 4 KiB `#Software` sniff and name hints |
| `iis.py` | Streaming W3C parser + format dispatcher |
| `iis_alt_formats.py` | HTTPERR, IIS native, NCSA Common, `.ibl` stub |
| `iis2es.py` | Bulk uploader; wildcard mapping for long strings |
| `OCSF_SCHEMA.md` / `ocsf_catalog.yaml` | Field catalog and drift gate |
| `validate_iis_ocsf.py` | Sample validator (`--no-api`) |

Family and classes: [ADR-0020](../adr/0020-iis-family-and-ocsf-classes.md).

## Formats

| Format | Detection | OCSF |
| --- | --- | --- |
| W3C Extended | `#Software: … Internet Information Services` or `u_ex*` / `extend*` names | HTTP Activity 4002, `record_kind=access` |
| HTTPERR | `#Software: … HTTP API` or `httperr*.log` (headerless uses fixed field order) | HTTP 4002 when method or status present; else Network Activity 4001 / Fail; `record_kind=httperr` |
| IIS native | `u_in*` / `inetsv*` (comma-separated) | HTTP 4002; `time_basis=local_unknown_offset` + parse warning |
| NCSA Common | `u_nc*` / `ncsa*` | HTTP 4002; timestamps honor the in-line offset |
| `.ibl` | basename `*.ibl` | Unsupported status, 0 records |

## UNVERIFIED

- Non-default log directories on every collector.
- Whether `applicationHost.config` logging overrides are visible without a config parser.
- `.ibl` binary layout (unsupported in v1).
- Full SigmaHQ `webserver` keyword behavior (Sigma ticket #629).
- Whether every IIS 7+ deployment enables HTTPERR `s-queuename` by default.

Public parser tests fetch plaso `test_data/iis/*.log` and `test_data/httperr/*.log` by pinned SHA-256 into `.cache/` only (never committed).
