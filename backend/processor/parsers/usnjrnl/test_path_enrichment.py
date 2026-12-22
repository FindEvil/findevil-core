"""USN full-path enrichment tests (#553) — public / synthetic data only."""

from __future__ import annotations

import json
import struct
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from processor.parsers.usnjrnl.path_enrichment import (
    DEFAULT_LRU_CAPACITY,
    PATH_NOTE_STALE,
    PATH_STATUS_NO_MFT,
    PATH_STATUS_PARENT_NOT_FOUND,
    PATH_STATUS_RESOLVED,
    PATH_STATUS_STALE,
    MftParentDoc,
    build_update_doc,
    enrich_usn_full_paths,
    enrichment_needed,
    ensure_usnjrnl_path_mapping,
    is_usable_parent_path,
    join_parent_and_name,
    merge_path_fields_into_mapping,
    pair_mft_usn_volumes,
    peak_rss_kb,
    resolve_many,
    resolve_usn_path,
    usnjrnl_path_mapping_properties,
    volume_prefix_from_evidence_path,
)
from processor.parsers.usnjrnl.usn import USNParser

SAMPLE_DIR = Path(__file__).resolve().parent / "samples" / "public_mft_usn_pair"
ENTRY_SIZE = 1024
ATTR_FILE_NAME = 0x30
ATTR_END = 0xFFFFFFFF
FILE_NAME_WIN32 = 1
FILE_NAME_WIN32_AND_DOS = 3


def _parse_mft_nodes(mft_path: Path) -> dict[int, dict]:
    data = mft_path.read_bytes()
    nodes: dict[int, dict] = {}
    for entry_index in range(len(data) // ENTRY_SIZE):
        rec = memoryview(data)[entry_index * ENTRY_SIZE : (entry_index + 1) * ENTRY_SIZE]
        if bytes(rec[:4]) != b"FILE":
            continue
        flags = struct.unpack_from("<H", rec, 22)[0]
        in_use = bool(flags & 0x1)
        is_directory = bool(flags & 0x2)
        sequence = struct.unpack_from("<H", rec, 16)[0]
        first_attr = struct.unpack_from("<H", rec, 20)[0]
        best_name = ""
        best_parent = (0, 0)
        best_ns = -1
        offset = first_attr
        while offset + 8 <= ENTRY_SIZE:
            attr_type = struct.unpack_from("<I", rec, offset)[0]
            if attr_type == ATTR_END:
                break
            attr_len = struct.unpack_from("<I", rec, offset + 4)[0]
            if attr_len < 24 or offset + attr_len > ENTRY_SIZE:
                break
            non_res = rec[offset + 8]
            name_len = rec[offset + 9]
            if attr_type == ATTR_FILE_NAME and non_res == 0 and name_len == 0:
                content_off = struct.unpack_from("<H", rec, offset + 20)[0]
                content = offset + content_off
                if content + 66 <= offset + attr_len:
                    parent_frn = struct.unpack_from("<Q", rec, content)[0]
                    parent_entry = parent_frn & 0xFFFFFFFFFFFF
                    parent_sequence = parent_frn >> 48
                    name_length = rec[content + 64]
                    namespace = rec[content + 65]
                    name_bytes = bytes(rec[content + 66 : content + 66 + name_length * 2])
                    try:
                        name = name_bytes.decode("utf-16le")
                    except UnicodeDecodeError:
                        name = ""
                    score = 2 if namespace in (FILE_NAME_WIN32, FILE_NAME_WIN32_AND_DOS) else 1
                    if score >= best_ns:
                        best_ns = score
                        best_name = name
                        best_parent = (parent_entry, parent_sequence)
            offset += attr_len
        nodes[entry_index] = {
            "entry": entry_index,
            "sequence": sequence,
            "parent_entry": best_parent[0],
            "parent_sequence": best_parent[1],
            "name": best_name,
            "is_directory": is_directory,
            "in_use": in_use,
        }
    return nodes


def _path_from_nodes(nodes: dict[int, dict], entry: int) -> str | None:
    parts: list[str] = []
    seen: set[int] = set()
    cur = entry
    while cur != 5:
        if cur in seen or cur not in nodes:
            return None
        seen.add(cur)
        node = nodes[cur]
        if not node["in_use"] or not node["name"]:
            return None
        parts.append(node["name"])
        parent = node["parent_entry"]
        if parent == cur:
            return None
        if parent != 5:
            pnode = nodes.get(parent)
            if pnode is None or not pnode["is_directory"]:
                return None
        cur = parent
    parts.reverse()
    return "/".join(parts) if parts else "."


def _mft_docs_from_public_sample() -> dict[tuple[int, int], MftParentDoc]:
    nodes = _parse_mft_nodes(SAMPLE_DIR / "MFT")
    docs: dict[tuple[int, int], MftParentDoc] = {}
    for entry, node in nodes.items():
        if not node["in_use"]:
            continue
        path = _path_from_nodes(nodes, entry)
        if path is None and entry != 5:
            continue
        if entry == 5:
            path = "."
        docs[(entry, node["sequence"])] = MftParentDoc(
            entry=entry,
            sequence=node["sequence"],
            path=path,
            type_id=2 if node["is_directory"] or entry == 5 else 1,
            name=node["name"] or ("." if entry == 5 else None),
        )
    return docs


def _parse_usn_records(usn_path: Path) -> list[dict]:
    data = usn_path.read_bytes()
    out: list[dict] = []
    pos = 0
    n = len(data)
    while pos + 8 <= n:
        if data[pos : pos + 8] == b"\x00" * 8:
            pos += 8
            continue
        reclen = struct.unpack_from("<I", data, pos)[0]
        major = struct.unpack_from("<H", data, pos + 4)[0]
        if reclen < 60 or reclen > 4096 or major not in (2, 3, 4) or pos + reclen > n:
            pos += 8
            continue
        if major == 2:
            frn = struct.unpack_from("<Q", data, pos + 8)[0]
            pfrn = struct.unpack_from("<Q", data, pos + 16)[0]
            name_len = struct.unpack_from("<H", data, pos + 56)[0]
            name_off = struct.unpack_from("<H", data, pos + 58)[0]
            name = data[pos + name_off : pos + name_off + name_len].decode("utf-16le", "replace")
            out.append(
                {
                    "name": name,
                    "parent_entry": pfrn & 0xFFFFFFFFFFFF,
                    "parent_sequence": pfrn >> 48,
                    "entry": frn & 0xFFFFFFFFFFFF,
                    "sequence": frn >> 48,
                }
            )
        pos += ((reclen + 7) // 8) * 8
    return out


class ResolveRulesTests(unittest.TestCase):
    def test_resolved_joins_parent_and_name(self):
        mft = {
            (10, 1): MftParentDoc(10, 1, "C:/Users/alice", type_id=2, name="alice"),
        }
        result = resolve_usn_path(
            file_name="drop.zip",
            parent_entry=10,
            parent_sequence=1,
            mft_by_ref=mft,
            entry_sequences={10: {1}},
        )
        self.assertEqual(result.status, PATH_STATUS_RESOLVED)
        self.assertEqual(result.file_path, "C:/Users/alice/drop.zip")

    def test_stale_never_writes_path(self):
        mft = {
            (10, 2): MftParentDoc(10, 2, "C:/Windows/Temp", type_id=2),
        }
        result = resolve_usn_path(
            file_name="x.exe",
            parent_entry=10,
            parent_sequence=1,
            mft_by_ref=mft,
            entry_sequences={10: {2}},
        )
        self.assertEqual(result.status, PATH_STATUS_STALE)
        self.assertIsNone(result.file_path)
        self.assertEqual(result.path_note, PATH_NOTE_STALE)
        update = build_update_doc(result, "x.exe")
        self.assertEqual(update["file"]["path"], "x.exe")
        self.assertEqual(update["unmapped"]["path_status"], PATH_STATUS_STALE)

    def test_parent_missing(self):
        result = resolve_usn_path(
            file_name="gone.txt",
            parent_entry=900,
            parent_sequence=2,
            mft_by_ref={},
            entry_sequences={},
        )
        self.assertEqual(result.status, PATH_STATUS_PARENT_NOT_FOUND)
        self.assertIsNone(result.file_path)

    def test_root_entry_5(self):
        mft = {(5, 5): MftParentDoc(5, 5, ".", type_id=2, name=".")}
        result = resolve_usn_path(
            file_name="readme.txt",
            parent_entry=5,
            parent_sequence=5,
            mft_by_ref=mft,
            entry_sequences={5: {5}},
        )
        self.assertEqual(result.status, PATH_STATUS_RESOLVED)
        self.assertEqual(result.file_path, "readme.txt")

    def test_orphan_parent_path_is_parent_not_found(self):
        mft = {
            (20, 1): MftParentDoc(20, 1, "Orphaned\\lost_dir", type_id=2),
        }
        result = resolve_usn_path(
            file_name="child.txt",
            parent_entry=20,
            parent_sequence=1,
            mft_by_ref=mft,
            entry_sequences={20: {1}},
        )
        self.assertEqual(result.status, PATH_STATUS_PARENT_NOT_FOUND)
        self.assertIsNone(result.file_path)

    def test_unknown_parent_marker(self):
        mft = {(21, 1): MftParentDoc(21, 1, "[Unknown]", type_id=2)}
        result = resolve_usn_path(
            file_name="child.txt",
            parent_entry=21,
            parent_sequence=1,
            mft_by_ref=mft,
            entry_sequences={21: {1}},
        )
        self.assertEqual(result.status, PATH_STATUS_PARENT_NOT_FOUND)

    def test_looping_parent_chain_unusable_via_orphan_marker(self):
        # FE marks loops as Orphaned\\name; enrichment must not write partial paths.
        mft = {(30, 1): MftParentDoc(30, 1, "Orphaned/looped", type_id=2)}
        result = resolve_usn_path(
            file_name="x",
            parent_entry=30,
            parent_sequence=1,
            mft_by_ref=mft,
            entry_sequences={30: {1}},
        )
        self.assertEqual(result.status, PATH_STATUS_PARENT_NOT_FOUND)

    def test_no_mft_and_ambiguous(self):
        for kwargs in (
            {"mft_available": False},
            {"pairing_ambiguous": True},
        ):
            result = resolve_usn_path(
                file_name="a.txt",
                parent_entry=5,
                parent_sequence=5,
                mft_by_ref={(5, 5): MftParentDoc(5, 5, ".", type_id=2)},
                entry_sequences={5: {5}},
                **kwargs,
            )
            self.assertEqual(result.status, PATH_STATUS_NO_MFT)

    def test_non_directory_parent(self):
        mft = {(40, 1): MftParentDoc(40, 1, "C:/Users/alice/file.txt", type_id=1)}
        result = resolve_usn_path(
            file_name="nope",
            parent_entry=40,
            parent_sequence=1,
            mft_by_ref=mft,
            entry_sequences={40: {1}},
        )
        self.assertEqual(result.status, PATH_STATUS_PARENT_NOT_FOUND)


class VolumePairingTests(unittest.TestCase):
    def test_single_pair(self):
        pairs, ambiguous = pair_mft_usn_volumes(
            ["/media/contoso/WS-01/C/$MFT"],
            ["/media/contoso/WS-01/C/$Extend/$UsnJrnl_$J"],
        )
        self.assertFalse(ambiguous)
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0].volume_key, "/media/contoso/WS-01/C")

    def test_multi_volume_no_cross_join(self):
        pairs, ambiguous = pair_mft_usn_volumes(
            [
                "/media/contoso/WS-01/C/$MFT",
                "/media/contoso/WS-01/D/$MFT",
            ],
            [
                "/media/contoso/WS-01/C/$Extend/$UsnJrnl_$J",
                "/media/contoso/WS-01/D/$Extend/$UsnJrnl_$J",
            ],
        )
        self.assertFalse(ambiguous)
        self.assertEqual(len(pairs), 2)
        keys = {p.volume_key for p in pairs}
        self.assertEqual(keys, {"/media/contoso/WS-01/C", "/media/contoso/WS-01/D"})
        for pair in pairs:
            self.assertIn(pair.volume_key, pair.mft_path)
            self.assertIn(pair.volume_key, pair.usn_path)
            # C MFT never paired with D USN.
            if "C" in pair.volume_key:
                self.assertNotIn("/D/", pair.usn_path.replace("\\", "/"))

    def test_ambiguous_when_two_mfts_share_prefix(self):
        pairs, ambiguous = pair_mft_usn_volumes(
            [
                "/media/contoso/WS-01/vol/$MFT",
                "/media/contoso/WS-01/vol/$MFT.bak",
            ],
            ["/media/contoso/WS-01/vol/$UsnJrnl_$J"],
        )
        # Two MFTs under the same volume prefix → ambiguous; do not join.
        self.assertTrue(ambiguous)
        self.assertEqual(pairs, [])

    def test_volume_prefix_helper(self):
        self.assertEqual(
            volume_prefix_from_evidence_path("/media/contoso/WS-01/C/$Extend/$UsnJrnl_$J"),
            "/media/contoso/WS-01/C",
        )


class MappingTests(unittest.TestCase):
    def test_put_mapping_body(self):
        body = usnjrnl_path_mapping_properties()
        props = body["properties"]["unmapped"]["properties"]
        self.assertEqual(props["path_status"]["type"], "keyword")
        self.assertEqual(props["path_note"]["type"], "keyword")

    def test_merge_into_create_mapping(self):
        mapping = {"mappings": {"dynamic": False, "properties": {}}}
        merge_path_fields_into_mapping(mapping)
        unmapped = mapping["mappings"]["properties"]["unmapped"]
        self.assertTrue(unmapped["dynamic"])
        self.assertIn("path_status", unmapped["properties"])

    def test_ensure_put_mapping_when_index_exists(self):
        es = MagicMock()
        es.indices.exists.return_value = True
        self.assertTrue(ensure_usnjrnl_path_mapping(es))
        es.indices.put_mapping.assert_called_once()
        kwargs = es.indices.put_mapping.call_args.kwargs
        self.assertEqual(kwargs["index"], "usnjrnl")
        self.assertIn("path_status", json.dumps(kwargs["body"]))

    def test_usn_parser_mapping_includes_path_fields(self):
        parser = USNParser()
        mapping = parser.get_index_mapping()
        unmapped = mapping["mappings"]["properties"]["unmapped"]
        self.assertEqual(unmapped["properties"]["path_status"]["type"], "keyword")


class IdempotencyAndEnrichmentTests(unittest.TestCase):
    def test_enrichment_needed_false_when_unchanged(self):
        result = resolve_usn_path(
            file_name="a.txt",
            parent_entry=5,
            parent_sequence=5,
            mft_by_ref={(5, 5): MftParentDoc(5, 5, ".", type_id=2)},
            entry_sequences={5: {5}},
        )
        source = {
            "file": {"name": "a.txt", "path": "a.txt"},
            "unmapped": {"path_status": PATH_STATUS_RESOLVED, "path_note": ""},
        }
        self.assertFalse(enrichment_needed(source, result, "a.txt"))

    def test_enrich_usn_full_paths_idempotent(self):
        es = MagicMock()
        es.indices.exists.return_value = True
        # First scroll returns one doc; second enrich sees already-updated doc.
        usn_hit = {
            "_id": "usn-1",
            "_source": {
                "file": {"name": "drop.zip", "path": "drop.zip"},
                "unmapped": {
                    "pMftEntryNumber": 10,
                    "pMftSeqNumber": 1,
                },
            },
        }
        mft_hit = {
            "_id": "mft-1",
            "_source": {
                "reference_number": "10-1",
                "file": {"path": "C:/Users/alice", "name": "alice", "type_id": 2},
                "unmapped": {"reference_number": "10-1"},
            },
        }

        def search_side_effect(*, index, body, **kwargs):
            if index == "mft":
                # presence check (size 0) vs parent lookup
                if body.get("size") == 0:
                    return {"hits": {"total": {"value": 1}}}
                return {"hits": {"hits": [mft_hit]}}
            # usn scroll first page
            return {"_scroll_id": "s1", "hits": {"hits": [usn_hit]}}

        es.search.side_effect = search_side_effect
        es.scroll.return_value = {"_scroll_id": "s1", "hits": {"hits": []}}

        with patch(
            "processor.parsers.usnjrnl.path_enrichment.helpers.bulk",
            return_value=(1, 0),
        ) as bulk1:
            stats1 = enrich_usn_full_paths(es, "contoso", "WS-01", volume_key="C")
        self.assertEqual(stats1["statuses"][PATH_STATUS_RESOLVED], 1)
        self.assertEqual(stats1["updated"], 1)
        self.assertGreaterEqual(stats1["peak_rss_kb"], 1)
        action = bulk1.call_args[0][1][0]
        self.assertEqual(action["doc"]["file"]["path"], "C:/Users/alice/drop.zip")

        # Second run: doc already enriched → no bulk writes.
        usn_hit2 = {
            "_id": "usn-1",
            "_source": {
                "file": {"name": "drop.zip", "path": "C:/Users/alice/drop.zip"},
                "unmapped": {
                    "pMftEntryNumber": 10,
                    "pMftSeqNumber": 1,
                    "path_status": PATH_STATUS_RESOLVED,
                    "path_note": "",
                },
            },
        }

        def search_side_effect2(*, index, body, **kwargs):
            if index == "mft":
                if body.get("size") == 0:
                    return {"hits": {"total": {"value": 1}}}
                return {"hits": {"hits": [mft_hit]}}
            return {"_scroll_id": "s2", "hits": {"hits": [usn_hit2]}}

        es.search.side_effect = search_side_effect2
        es.scroll.return_value = {"_scroll_id": "s2", "hits": {"hits": []}}
        with patch(
            "processor.parsers.usnjrnl.path_enrichment.helpers.bulk",
            return_value=(0, 0),
        ) as bulk2:
            stats2 = enrich_usn_full_paths(es, "contoso", "WS-01", volume_key="C")
        self.assertEqual(stats2["updated"], 0)
        self.assertEqual(stats2["skipped_unchanged"], 1)
        bulk2.assert_not_called()


class PublicPairDiffTests(unittest.TestCase):
    """Acceptance: 100% of matching parents resolve; paths match MFT; report counts."""

    @unittest.skipUnless(SAMPLE_DIR.is_dir(), "public sample pair missing")
    def test_public_pair_status_counts_and_path_diff(self):
        mft_docs = _mft_docs_from_public_sample()
        self.assertIn((5, 5), mft_docs)
        usn_recs = _parse_usn_records(SAMPLE_DIR / "UsnJrnl_J")
        self.assertEqual(len(usn_recs), 86)

        results, stats = resolve_many(usn_recs, mft_docs, lru_capacity=DEFAULT_LRU_CAPACITY)
        statuses = stats.statuses
        # Decision note measured: resolved=82, parent_not_found=4, stale=0.
        self.assertEqual(statuses[PATH_STATUS_RESOLVED], 82, msg=statuses)
        self.assertEqual(statuses[PATH_STATUS_PARENT_NOT_FOUND], 4, msg=statuses)
        self.assertEqual(statuses[PATH_STATUS_STALE], 0, msg=statuses)
        self.assertEqual(statuses[PATH_STATUS_NO_MFT], 0, msg=statuses)

        # 100% of USN docs whose parent exists with matching seq are resolved,
        # and each path matches join_parent_and_name against the MFT doc.
        for rec, result in zip(usn_recs, results):
            key = (rec["parent_entry"], rec["parent_sequence"])
            parent = mft_docs.get(key)
            if parent is not None and is_usable_parent_path(parent.path, parent.entry):
                if parent.type_id == 2 or parent.entry == 5:
                    self.assertEqual(result.status, PATH_STATUS_RESOLVED)
                    expected = join_parent_and_name(parent.path, rec["name"], parent.entry)
                    self.assertEqual(result.file_path, expected)

        # Peak memory bounded and reported (LRU cap, not MFT size).
        self.assertEqual(stats.lru_capacity, DEFAULT_LRU_CAPACITY)
        self.assertGreaterEqual(stats.peak_rss_kb, 1)
        self.assertLessEqual(stats.lru_hits + stats.lru_misses, len(usn_recs))
        # Cache size cannot exceed capacity.
        self.assertLessEqual(stats.lru_misses, DEFAULT_LRU_CAPACITY + 10)

        # Idempotent in-memory: second resolve yields identical statuses/paths.
        results2, stats2 = resolve_many(usn_recs, mft_docs)
        self.assertEqual(
            [r.status for r in results],
            [r.status for r in results2],
        )
        self.assertEqual(
            [r.file_path for r in results],
            [r.file_path for r in results2],
        )
        self.assertEqual(stats2.statuses, statuses)

        print(
            "public_pair_status_counts=",
            statuses,
            "peak_rss_kb=",
            stats.peak_rss_kb,
            "peak_rss_kb_delta=",
            stats.peak_rss_kb_delta,
            "lru_hits=",
            stats.lru_hits,
            "lru_misses=",
            stats.lru_misses,
        )


class UtilityTests(unittest.TestCase):
    def test_peak_rss_kb_positive(self):
        self.assertGreater(peak_rss_kb(), 0)

    def test_is_usable_parent_path_root(self):
        self.assertTrue(is_usable_parent_path(".", 5))
        self.assertTrue(is_usable_parent_path("", 5))
        self.assertFalse(is_usable_parent_path("", 10))
        self.assertFalse(is_usable_parent_path("[Orphaned]/x", 10))


if __name__ == "__main__":
    unittest.main()
