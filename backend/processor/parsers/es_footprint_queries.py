"""Fixed Elasticsearch queries used for footprint regression checks (#670 AC-2)."""

from __future__ import annotations

from typing import Any, Final

CASE_NAME: Final[str] = "footprint_ac2"
SYSTEM_NAME: Final[str] = "ws-01"

# (name, index, body) — indices are ephemeral measure indices in tests.
EvtxQuery = tuple[str, dict[str, Any]]
MftQuery = tuple[str, dict[str, Any]]

EVTX_FOOTPRINT_QUERIES: Final[tuple[EvtxQuery, ...]] = (
    (
        "term_metadata_event_code",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {"term": {"metadata.event_code": "4624"}},
                    ]
                }
            },
            "sort": [{"@timestamp": "desc"}, {"_id": "asc"}],
        },
    ),
    (
        "term_logon_type_id",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {"term": {"logon_type_id": 3}},
                    ]
                }
            },
            "sort": [{"_id": "asc"}],
        },
    ),
    (
        "wildcard_search_blob",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {
                            "wildcard": {
                                "search_blob.wildcard": {
                                    "value": "*EXAMPLE*",
                                    "case_insensitive": True,
                                }
                            }
                        },
                    ]
                }
            },
            "sort": [{"_id": "asc"}],
        },
    ),
    (
        "range_timestamp",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": "2020-01-01T00:00:00Z",
                                    "lte": "2030-01-01T00:00:00Z",
                                }
                            }
                        },
                    ]
                }
            },
            "sort": [{"@timestamp": "desc"}, {"_id": "asc"}],
        },
    ),
    (
        "agg_actor_user_keyword",
        {
            "size": 0,
            "query": {"term": {"case_name": CASE_NAME}},
            "aggs": {"users": {"terms": {"field": "actor.user.name.keyword", "size": 5}}},
        },
    ),
    (
        "sigma_style_channel_and_event",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {"term": {"system_name": SYSTEM_NAME}},
                        {"term": {"metadata.event_code": "4624"}},
                        {"term": {"unmapped.channel": "Security"}},
                    ]
                }
            },
            "sort": [{"_id": "asc"}],
        },
    ),
)

MFT_FOOTPRINT_QUERIES: Final[tuple[MftQuery, ...]] = (
    (
        "term_class_uid",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {"term": {"class_uid": 1001}},
                    ]
                }
            },
            "sort": [{"_id": "asc"}],
        },
    ),
    (
        "wildcard_search_blob_path",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {
                            "wildcard": {
                                "search_blob.wildcard": {
                                    "value": "*Windows*",
                                    "case_insensitive": True,
                                }
                            }
                        },
                    ]
                }
            },
            "sort": [{"_id": "asc"}],
        },
    ),
    (
        "term_file_path_keyword",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {"wildcard": {"file.path.keyword": "*"}},
                    ]
                }
            },
            "sort": [{"file.path.keyword": "asc"}, {"_id": "asc"}],
        },
    ),
    (
        "range_file_created_time",
        {
            "size": 10,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": CASE_NAME}},
                        {
                            "range": {
                                "file.created_time": {
                                    "gte": "1970-01-01T00:00:00Z",
                                    "lte": "2100-01-01T00:00:00Z",
                                }
                            }
                        },
                    ]
                }
            },
            "sort": [{"_id": "asc"}],
        },
    ),
)


def hit_total(resp: dict[str, Any]) -> int:
    total = resp.get("hits", {}).get("total", 0)
    if isinstance(total, dict):
        return int(total.get("value") or 0)
    return int(total or 0)


def top_hit_ids(resp: dict[str, Any], *, limit: int = 10) -> list[str]:
    hits = resp.get("hits", {}).get("hits") or []
    return [str(h.get("_id")) for h in hits[:limit]]


def aggregation_bucket_keys(resp: dict[str, Any], agg_name: str) -> list[str]:
    buckets = (resp.get("aggregations") or {}).get(agg_name, {}).get("buckets") or []
    return [str(b.get("key")) for b in buckets]
