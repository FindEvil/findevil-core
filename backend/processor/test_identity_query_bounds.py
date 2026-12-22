"""Identity sync must page Elasticsearch instead of one huge aggregation."""

from __future__ import annotations

from unittest.mock import MagicMock

from django.test import SimpleTestCase

from processor.identity_artifacts import (
    IDENTITY_COMPOSITE_PAGE,
    IDENTITY_GROUP_PAGE,
    IDENTITY_REGISTRY_PAGE,
    _aggregate_evtx_group_privilege_observations,
    _aggregate_from_registry,
    _aggregate_from_user_bearing_indices,
)


class IdentityQueryBoundTests(SimpleTestCase):
    def test_composite_pages_past_the_first_window(self):
        es = MagicMock()
        first = {
            "aggregations": {
                "sid": {
                    "buckets": [{"key": {"sid": "S-1-5-21-111-222-333-1001"}, "doc_count": 1}],
                    "after_key": {"sid": "S-1-5-21-111-222-333-1001"},
                }
            }
        }
        second = {
            "aggregations": {
                "sid": {
                    "buckets": [{"key": {"sid": "S-1-5-21-111-222-333-1002"}, "doc_count": 1}],
                }
            }
        }
        es.search.side_effect = [first, second]
        # Force a second page by pretending the first page was full.
        buckets = []
        original = IDENTITY_COMPOSITE_PAGE
        try:
            import processor.identity_artifacts as mod

            mod.IDENTITY_COMPOSITE_PAGE = 1
            buckets = mod._composite_buckets(
                es,
                index="evtx",
                case_name="contoso",
                agg_name="sid",
                field="actor.user.uid",
                sub_aggs={},
            )
        finally:
            import processor.identity_artifacts as mod

            mod.IDENTITY_COMPOSITE_PAGE = original

        self.assertEqual(
            [b["key"] for b in buckets],
            ["S-1-5-21-111-222-333-1001", "S-1-5-21-111-222-333-1002"],
        )
        bodies = [call.kwargs["body"] for call in es.search.call_args_list]
        self.assertNotIn("terms", bodies[0]["aggs"]["sid"])
        self.assertEqual(bodies[0]["aggs"]["sid"]["composite"]["size"], 1)
        self.assertEqual(
            bodies[1]["aggs"]["sid"]["composite"]["after"],
            {"sid": "S-1-5-21-111-222-333-1001"},
        )
        joined = str(bodies)
        self.assertIn("actor.user.uid", joined)
        self.assertNotIn("actor.user.uid.keyword", joined)

    def test_user_bearing_query_uses_keyword_composite_not_size_10000(self):
        es = MagicMock()
        es.search.return_value = {"aggregations": {"sid": {"buckets": []}, "name": {"buckets": []}}}
        _aggregate_from_user_bearing_indices(es, "contoso")
        for call in es.search.call_args_list:
            body = call.kwargs["body"]
            self.assertEqual(body["size"], 0)
            text = str(body)
            self.assertNotIn("10000", text)
            self.assertIn("actor.user.name.keyword", text)
            self.assertNotIn('"field": "actor.user.name"', text)
            self.assertNotIn("actor.user.uid.keyword", text)
            self.assertIn("actor.user.uid", text)
            self.assertIn("actor.user.domain", text)
            self.assertIn("valid_min_ts", text)
        # First composite queries evtx directly because actor.user.uid is keyword there.
        self.assertEqual(es.search.call_args_list[0].kwargs["index"], "evtx")

    def test_registry_and_group_queries_page_with_search_after(self):
        es = MagicMock()
        es.search.return_value = {"hits": {"hits": []}}
        _aggregate_from_registry(es, "contoso")
        body = es.search.call_args.kwargs["body"]
        self.assertEqual(body["size"], IDENTITY_REGISTRY_PAGE)
        self.assertIn("sort", body)

        es.search.reset_mock()
        es.search.return_value = {"hits": {"hits": []}}
        _aggregate_evtx_group_privilege_observations(es, "contoso")
        body = es.search.call_args.kwargs["body"]
        self.assertEqual(body["size"], IDENTITY_GROUP_PAGE)
        self.assertLess(body["size"], 2000)
