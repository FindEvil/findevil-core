"""SRUM tests — synthetic / hand-built rows only (no client data)."""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from processor.file_type_detector import route_file
from processor.parsers.srum.srum import (
    OCSF_ACTIVITY_ID,
    OCSF_CATEGORY_UID,
    OCSF_CLASS_UID,
    OCSF_TYPE_UID,
    SRUM_TABLE_APP_RESOURCE,
    SRUM_TABLE_NETWORK_CONNECTIVITY,
    SRUM_TABLE_NETWORK_USAGE,
    TABLE_APP_RESOURCE,
    TABLE_ID_MAP,
    TABLE_NETWORK_CONNECTIVITY,
    TABLE_NETWORK_USAGE,
    SRUM_UNMAPPED_FIELD_NAMES,
    SrumParseCounters,
    build_id_map_from_rows,
    filetime_to_utc,
    map_app_resource_usage_row,
    map_network_connectivity_row,
    map_network_usage_row,
    ole_date_to_utc,
    record_to_ocsf,
    resolve_with_counter,
    run_srum_parse,
)
from processor.parsers.srum.srum2es import _SRUM_UNMAPPED_MAPPING
from processor.parsers.srum.srum2es import SRUMParser
from processor.parsers.srum.table_reader import (
    DB_STATE_OFFSET,
    ESE_MAGIC,
    JET_DBSTATE_CLEAN_SHUTDOWN,
    JET_DBSTATE_DIRTY_SHUTDOWN,
    REASON_EMPTY,
    REASON_NOT_ESE,
    REASON_TRUNCATED,
    REASON_UNOPENABLE,
    SrumOpenError,
    read_header_db_state,
    table_reader_from_rows,
    validate_srum_path,
)

# Hand-built from libyal esedb-kb SRUM format notes (not parser output).
# S-1-5-21-111-222-333-1001 — synthetic contoso-style SID.
_SID_BYTES = (
    bytes(
        [
            0x01,  # revision
            0x05,  # sub-authority count
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x05,  # NT authority
        ]
    )
    + struct.pack("<IIII", 21, 111, 222, 333)
    + struct.pack("<I", 1001)
)

_APP_PATH = r"\Device\HarddiskVolume3\Windows\System32\notepad.exe"
_APP_BLOB = (_APP_PATH + "\x00").encode("utf-16-le")

# 2023-01-01 00:00:00 UTC as OLE days since 1899-12-30.
_OLE_2023_01_01 = float(
    (datetime(2023, 1, 1, tzinfo=timezone.utc) - datetime(1899, 12, 30, tzinfo=timezone.utc)).days
)
# 2023-06-15 12:00:00 UTC as FILETIME ticks.
_FT_2023_06_15 = (
    int(datetime(2023, 6, 15, 12, 0, 0, tzinfo=timezone.utc).timestamp() * 10_000_000)
    + 116444736000000000
)


def _id_map_rows() -> list[dict]:
    return [
        {"IdType": 0, "IdIndex": 1, "IdBlob": _APP_BLOB},
        {"IdType": 3, "IdIndex": 2, "IdBlob": _SID_BYTES},
    ]


def _ese_header(*, state: int = JET_DBSTATE_CLEAN_SHUTDOWN, size: int = 64) -> bytes:
    header = bytearray(max(size, DB_STATE_OFFSET + 4))
    header[0:4] = ESE_MAGIC
    struct.pack_into("<I", header, DB_STATE_OFFSET, state)
    return bytes(header[:size] if size < len(header) else header)


def _network_usage_row(**overrides: object) -> dict:
    row = {
        "AutoIncId": 1,
        "TimeStamp": _OLE_2023_01_01,
        "AppId": 1,
        "UserId": 2,
        "InterfaceLuid": 1689399632855040,
        "L2ProfileId": 3,
        "L2ProfileFlags": 0,
        "BytesSent": 1024,
        "BytesRecvd": 2048,
    }
    row.update(overrides)
    return row


def _network_connectivity_row(**overrides: object) -> dict:
    row = {
        "AutoIncId": 1,
        "TimeStamp": _OLE_2023_01_01,
        "AppId": 1,
        "UserId": 2,
        "InterfaceLuid": 1689399632855040,
        "L2ProfileId": 3,
        "ConnectedTime": 3600,
        "ConnectStartTime": _FT_2023_06_15,
        "L2ProfileFlags": 0,
    }
    row.update(overrides)
    return row


def _app_resource_row(**overrides: object) -> dict:
    # Hand-built from libyal Application Resource Usage column list.
    row = {
        "AutoIncId": 1,
        "TimeStamp": _OLE_2023_01_01,
        "AppId": 1,
        "UserId": 2,
        "ForegroundCycleTime": 1_000_000,
        "BackgroundCycleTime": 2_000_000,
        "FaceTime": 3_000_000,
        "ForegroundBytesRead": 100,
        "ForegroundBytesWritten": 200,
        "ForegroundNumReadOperations": 3,
        "ForegroundNumWriteOperations": 4,
        "BackgroundBytesRead": 500,
        "BackgroundBytesWritten": 600,
        "BackgroundNumReadOperations": 7,
        "BackgroundNumWriteOperations": 8,
    }
    row.update(overrides)
    return row


class IdMapTests(unittest.TestCase):
    def test_resolves_app_name_and_sid_keeps_raw_ids(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        app = id_map.resolve(1)
        user = id_map.resolve(2)
        self.assertTrue(app.resolved)
        self.assertEqual(app.raw_id, 1)
        self.assertEqual(app.id_kind, "app")
        self.assertEqual(app.value, _APP_PATH)
        self.assertTrue(user.resolved)
        self.assertEqual(user.raw_id, 2)
        self.assertEqual(user.id_kind, "user")
        self.assertEqual(user.value, "S-1-5-21-111-222-333-1001")

    def test_unknown_id_counted_never_dropped(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters()
        missing = resolve_with_counter(id_map, 99, counters)
        self.assertFalse(missing.resolved)
        self.assertEqual(missing.raw_id, 99)
        self.assertIsNone(missing.value)
        self.assertEqual(counters.unresolved_id, 1)


class TimeHelperTests(unittest.TestCase):
    def test_ole_date_known_value_is_utc(self) -> None:
        dt = ole_date_to_utc(_OLE_2023_01_01)
        assert dt is not None
        self.assertEqual(dt.tzinfo, timezone.utc)
        self.assertEqual(dt.year, 2023)
        self.assertEqual(dt.month, 1)
        self.assertEqual(dt.day, 1)

    def test_ole_zero_and_bytes_sentinel_null(self) -> None:
        self.assertIsNone(ole_date_to_utc(0))
        self.assertIsNone(ole_date_to_utc(0.0))
        self.assertIsNone(ole_date_to_utc(struct.pack("<d", 0.0)))

    def test_filetime_known_value_is_utc(self) -> None:
        dt = filetime_to_utc(116444736000000000)
        assert dt is not None
        self.assertEqual(dt, datetime(1970, 1, 1, tzinfo=timezone.utc))

    def test_filetime_zero_sentinel_null(self) -> None:
        self.assertIsNone(filetime_to_utc(0))
        self.assertIsNone(filetime_to_utc(b"\x00" * 8))


class FailureReasonTests(unittest.TestCase):
    def test_empty_file_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SRUDB.dat"
            path.write_bytes(b"")
            with self.assertRaises(SrumOpenError) as ctx:
                validate_srum_path(path)
            self.assertEqual(ctx.exception.reason, REASON_EMPTY)

    def test_truncated_16_byte_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SRUDB.dat"
            path.write_bytes(b"\x00" * 16)
            with self.assertRaises(SrumOpenError) as ctx:
                validate_srum_path(path)
            self.assertEqual(ctx.exception.reason, REASON_TRUNCATED)

            path.write_bytes(ESE_MAGIC + b"\x00" * 12)
            with self.assertRaises(SrumOpenError) as ctx:
                validate_srum_path(path)
            self.assertEqual(ctx.exception.reason, REASON_TRUNCATED)

    def test_non_ese_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SRUDB.dat"
            path.write_bytes(b"Not an ESE database!!!!")
            with self.assertRaises(SrumOpenError) as ctx:
                validate_srum_path(path)
            self.assertEqual(ctx.exception.reason, REASON_NOT_ESE)

    def test_garbage_with_ese_magic_unopenable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SRUDB.dat"
            path.write_bytes(_ese_header(size=64) + b"garbage-not-a-database")

            fake_pyesedb = mock.MagicMock()
            fake_file = mock.MagicMock()
            fake_file.open.side_effect = OSError("not a real ESE database")
            fake_pyesedb.file.return_value = fake_file

            import processor.parsers.srum.table_reader as tr

            with mock.patch.dict("sys.modules", {"pyesedb": fake_pyesedb}):
                with self.assertRaises(SrumOpenError) as ctx:
                    tr.open_table_reader(path)
                self.assertEqual(ctx.exception.reason, REASON_UNOPENABLE)

                outcome = run_srum_parse(path)
                self.assertFalse(outcome.ok)
                self.assertEqual(outcome.reason, REASON_UNOPENABLE)

    def test_parser_returns_distinct_reasons_without_raising(self) -> None:
        parser = SRUMParser()
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.dat"
            empty.write_bytes(b"")
            result = parser.parse(empty, Path(tmp))
            self.assertFalse(result.success)
            self.assertEqual(result.error, REASON_EMPTY)

            truncated = Path(tmp) / "trunc.dat"
            truncated.write_bytes(b"\x00" * 16)
            result = parser.parse(truncated, Path(tmp))
            self.assertFalse(result.success)
            self.assertEqual(result.error, REASON_TRUNCATED)

            non_ese = Path(tmp) / "noise.dat"
            non_ese.write_bytes(b"abcdefghijklmnop!!!!")
            result = parser.parse(non_ese, Path(tmp))
            self.assertFalse(result.success)
            self.assertEqual(result.error, REASON_NOT_ESE)


class DbStateAndCountersTests(unittest.TestCase):
    def test_header_db_state_dirty_and_clean(self) -> None:
        self.assertEqual(
            read_header_db_state(_ese_header(state=JET_DBSTATE_DIRTY_SHUTDOWN)),
            "dirty",
        )
        self.assertEqual(
            read_header_db_state(_ese_header(state=JET_DBSTATE_CLEAN_SHUTDOWN)),
            "clean",
        )

    def test_seam_parse_builds_id_map_and_emits_provider_tables(self) -> None:
        reader = table_reader_from_rows(
            {
                TABLE_ID_MAP: _id_map_rows(),
                TABLE_NETWORK_USAGE: [_network_usage_row()],
                TABLE_APP_RESOURCE: [_app_resource_row()],
                TABLE_NETWORK_CONNECTIVITY: [_network_connectivity_row()],
                "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": [{"AppId": 1}],
            },
            db_state="dirty",
            path="synthetic-SRUDB.dat",
        )
        outcome = run_srum_parse(
            "synthetic-SRUDB.dat",
            reader=reader,
            system_name="WS-01",
            source_path="media/contoso/WS-01/SRUDB.dat",
        )
        records = list(outcome.iter_records())
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.counters.db_state, "dirty")
        self.assertEqual(outcome.counters.id_map_entries, 2)
        self.assertEqual(outcome.counters.rows_per_table[TABLE_ID_MAP], 2)
        self.assertEqual(outcome.counters.rows_per_table[TABLE_NETWORK_USAGE], 1)
        self.assertEqual(outcome.counters.rows_per_table[TABLE_APP_RESOURCE], 1)
        self.assertEqual(outcome.counters.rows_per_table[TABLE_NETWORK_CONNECTIVITY], 1)
        # Energy Usage still skipped.
        self.assertEqual(outcome.counters.skipped_table, 1)
        self.assertEqual(len(records), 3)
        by_table = {r["srum_table"]: r for r in records}
        usage = by_table[SRUM_TABLE_NETWORK_USAGE]
        app = by_table[SRUM_TABLE_APP_RESOURCE]
        conn = by_table[SRUM_TABLE_NETWORK_CONNECTIVITY]
        self.assertEqual(usage["app_name"], _APP_PATH)
        self.assertEqual(usage["user_sid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(usage["bytes_sent"], 1024)
        self.assertEqual(usage["bytes_received"], 2048)
        self.assertEqual(usage["system_name"], "WS-01")
        self.assertEqual(usage["source_path"], "media/contoso/WS-01/SRUDB.dat")
        self.assertEqual(usage["db_state"], "dirty")
        self.assertTrue(str(usage["timestamp"]).startswith("2023-01-01"))
        self.assertEqual(app["foreground_cycle_time"], 1_000_000)
        self.assertEqual(app["background_bytes_written"], 600)
        self.assertEqual(app["face_time"], 3_000_000)
        self.assertNotIn("interface_luid", app)
        self.assertEqual(conn["connected_time"], 3600)
        self.assertTrue(str(conn["connect_start_time"]).startswith("2023-06-15"))


class NetworkTableMappingTests(unittest.TestCase):
    def test_network_usage_fields_utc_and_sentinels_null(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters(db_state="clean")
        rec = map_network_usage_row(
            _network_usage_row(TimeStamp=0.0, BytesSent=50, BytesRecvd=60),
            id_map,
            counters,
            system_name="WS-01",
            source_path="C:\\Windows\\System32\\sru\\SRUDB.dat",
            db_state="clean",
        )
        self.assertEqual(rec["srum_table"], SRUM_TABLE_NETWORK_USAGE)
        self.assertIsNone(rec["timestamp"])
        self.assertEqual(rec["app_id"], 1)
        self.assertEqual(rec["app_name"], _APP_PATH)
        self.assertEqual(rec["user_id"], 2)
        self.assertEqual(rec["user_sid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(rec["interface_luid"], 1689399632855040)
        self.assertEqual(rec["l2_profile_id"], 3)
        self.assertEqual(rec["bytes_sent"], 50)
        self.assertEqual(rec["bytes_received"], 60)
        self.assertEqual(rec["db_state"], "clean")
        self.assertEqual(rec["system_name"], "WS-01")

    def test_network_connectivity_filetime_sentinel_null(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters(db_state="clean")
        rec = map_network_connectivity_row(
            _network_connectivity_row(ConnectStartTime=0),
            id_map,
            counters,
            system_name="WS-01",
            source_path="synthetic-SRUDB.dat",
            db_state="clean",
        )
        self.assertEqual(rec["srum_table"], SRUM_TABLE_NETWORK_CONNECTIVITY)
        self.assertIsNone(rec["connect_start_time"])
        self.assertEqual(rec["connected_time"], 3600)
        self.assertTrue(str(rec["timestamp"]).endswith("Z") or "+" in str(rec["timestamp"]))

    def test_missing_columns_tolerated_and_counted(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters()
        # Only AppId present — other columns missing, not fatal.
        rec = map_network_usage_row(
            {"AppId": 1},
            id_map,
            counters,
            system_name="WS-01",
            source_path="synthetic",
            db_state="clean",
        )
        self.assertEqual(rec["app_id"], 1)
        self.assertIsNone(rec["user_id"])
        self.assertIsNone(rec["user_sid"])
        self.assertIsNone(rec["timestamp"])
        self.assertIsNone(rec["bytes_sent"])
        self.assertIsNone(rec["bytes_received"])
        self.assertGreater(counters.missing_columns, 0)
        self.assertEqual(counters.unresolved_id, 0)

    def test_missing_app_and_user_ids_are_null_not_zero(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters()
        before_missing = counters.missing_columns
        rec = map_network_usage_row(
            {"TimeStamp": _OLE_2023_01_01, "BytesSent": 10, "BytesRecvd": 20},
            id_map,
            counters,
            system_name="WS-01",
            source_path="synthetic",
            db_state="clean",
        )
        self.assertIsNone(rec["app_id"])
        self.assertIsNone(rec["app_name"])
        self.assertIsNone(rec["user_id"])
        self.assertIsNone(rec["user_sid"])
        self.assertEqual(rec["bytes_sent"], 10)
        self.assertEqual(counters.unresolved_id, 0)
        self.assertGreaterEqual(counters.missing_columns, before_missing + 2)

    def test_corrupt_row_and_unreadable_table_counters(self) -> None:
        class _BoomReader:
            db_state = "clean"

            def table_names(self) -> list[str]:
                return [
                    TABLE_ID_MAP,
                    TABLE_NETWORK_USAGE,
                    TABLE_NETWORK_CONNECTIVITY,
                ]

            def iter_rows(self, table_name: str):
                if table_name == TABLE_ID_MAP:
                    yield from _id_map_rows()
                    return
                if table_name == TABLE_NETWORK_USAGE:
                    yield _network_usage_row()
                    yield "not-a-dict"  # corrupt
                    yield _network_usage_row(AutoIncId=2, BytesSent=1, BytesRecvd=2)
                    return
                if table_name == TABLE_NETWORK_CONNECTIVITY:
                    raise RuntimeError("table page unreadable")
                return
                yield  # pragma: no cover

            def close(self) -> None:
                return None

        outcome = run_srum_parse(
            "synthetic-SRUDB.dat",
            reader=_BoomReader(),
            system_name="WS-01",
            source_path="synthetic-SRUDB.dat",
        )
        records = list(outcome.iter_records())
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.counters.corrupt_rows, 1)
        self.assertEqual(outcome.counters.unreadable_tables, 1)
        self.assertEqual(outcome.counters.rows_per_table[TABLE_NETWORK_USAGE], 2)
        self.assertEqual(outcome.counters.rows_per_table.get(TABLE_NETWORK_CONNECTIVITY, 0), 0)
        self.assertEqual(len(records), 2)
        self.assertTrue(all(r["srum_table"] == SRUM_TABLE_NETWORK_USAGE for r in records))

    def test_mid_table_failure_keeps_emitted_row_count(self) -> None:
        class _MidFailReader:
            db_state = "clean"

            def table_names(self) -> list[str]:
                return [TABLE_ID_MAP, TABLE_NETWORK_USAGE]

            def iter_rows(self, table_name: str):
                if table_name == TABLE_ID_MAP:
                    yield from _id_map_rows()
                    return
                if table_name == TABLE_NETWORK_USAGE:
                    yield _network_usage_row(AutoIncId=1, BytesSent=1, BytesRecvd=1)
                    yield _network_usage_row(AutoIncId=2, BytesSent=2, BytesRecvd=2)
                    raise RuntimeError("page checksum failed mid-table")
                return
                yield  # pragma: no cover

            def close(self) -> None:
                return None

        outcome = run_srum_parse(
            "synthetic-SRUDB.dat",
            reader=_MidFailReader(),
            system_name="WS-01",
            source_path="synthetic-SRUDB.dat",
        )
        records = list(outcome.iter_records())
        self.assertEqual(len(records), 2)
        self.assertEqual(outcome.counters.unreadable_tables, 1)
        # Already-emitted rows stay counted (not forced back to 0).
        self.assertEqual(outcome.counters.rows_per_table[TABLE_NETWORK_USAGE], 2)

    def test_close_records_stops_iteration_and_is_idempotent(self) -> None:
        reader = table_reader_from_rows(
            {
                TABLE_ID_MAP: _id_map_rows(),
                TABLE_NETWORK_USAGE: [
                    _network_usage_row(AutoIncId=1),
                    _network_usage_row(AutoIncId=2),
                    _network_usage_row(AutoIncId=3),
                ],
            },
            db_state="clean",
        )
        outcome = run_srum_parse(
            "synthetic-SRUDB.dat",
            reader=reader,
            system_name="WS-01",
            source_path="synthetic",
        )
        first = next(outcome.iter_records())
        self.assertEqual(first["srum_table"], SRUM_TABLE_NETWORK_USAGE)
        outcome.close_records()
        outcome.close_records()  # idempotent
        self.assertEqual(list(outcome.iter_records()), [])

    def test_iter_actions_stream_from_seam_rows(self) -> None:
        reader = table_reader_from_rows(
            {
                TABLE_ID_MAP: _id_map_rows(),
                TABLE_NETWORK_USAGE: [_network_usage_row()],
                TABLE_APP_RESOURCE: [_app_resource_row()],
                TABLE_NETWORK_CONNECTIVITY: [_network_connectivity_row()],
            },
            db_state="clean",
        )
        outcome = run_srum_parse(
            "synthetic-SRUDB.dat",
            reader=reader,
            system_name="WS-01",
            source_path="media/contoso/WS-01/SRUDB.dat",
        )
        parser = SRUMParser()
        actions = list(parser.iter_actions_from_outcome(outcome, "contoso", "WS-01"))
        self.assertEqual(len(actions), 3)
        for action in actions:
            self.assertEqual(action["_index"], "srum")
            src = action["_source"]
            self.assertEqual(src["type"], "srum")
            self.assertEqual(src["case_name"], "contoso")
            self.assertEqual(src["system_name"], "WS-01")
            self.assertEqual(src["class_uid"], OCSF_CLASS_UID)
            self.assertEqual(src["activity_id"], OCSF_ACTIVITY_ID)
            self.assertEqual(src["type_uid"], OCSF_TYPE_UID)
            srum = src["unmapped"]["srum"]
            self.assertIn(
                srum["srum_table"],
                {
                    SRUM_TABLE_NETWORK_USAGE,
                    SRUM_TABLE_APP_RESOURCE,
                    SRUM_TABLE_NETWORK_CONNECTIVITY,
                },
            )
            self.assertEqual(srum["db_state"], "clean")
            self.assertEqual(src["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")
            self.assertEqual(src["process"]["name"], "notepad.exe")
            if src.get("time") is not None:
                self.assertTrue(str(src["@timestamp"]).startswith("2023-01-01"))


class AppResourceMappingTests(unittest.TestCase):
    def test_app_resource_fields_and_common_shape(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters(db_state="clean")
        rec = map_app_resource_usage_row(
            _app_resource_row(),
            id_map,
            counters,
            system_name="WS-01",
            source_path="media/contoso/WS-01/SRUDB.dat",
            db_state="clean",
        )
        self.assertEqual(rec["srum_table"], SRUM_TABLE_APP_RESOURCE)
        self.assertTrue(str(rec["timestamp"]).startswith("2023-01-01"))
        self.assertEqual(rec["app_id"], 1)
        self.assertEqual(rec["app_name"], _APP_PATH)
        self.assertEqual(rec["user_id"], 2)
        self.assertEqual(rec["user_sid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(rec["foreground_cycle_time"], 1_000_000)
        self.assertEqual(rec["background_cycle_time"], 2_000_000)
        self.assertEqual(rec["face_time"], 3_000_000)
        self.assertEqual(rec["foreground_bytes_read"], 100)
        self.assertEqual(rec["foreground_bytes_written"], 200)
        self.assertEqual(rec["foreground_num_read_operations"], 3)
        self.assertEqual(rec["foreground_num_write_operations"], 4)
        self.assertEqual(rec["background_bytes_read"], 500)
        self.assertEqual(rec["background_bytes_written"], 600)
        self.assertEqual(rec["background_num_read_operations"], 7)
        self.assertEqual(rec["background_num_write_operations"], 8)
        self.assertEqual(rec["db_state"], "clean")
        self.assertEqual(rec["system_name"], "WS-01")
        self.assertEqual(rec["source_path"], "media/contoso/WS-01/SRUDB.dat")
        self.assertNotIn("interface_luid", rec)
        self.assertNotIn("l2_profile_id", rec)
        self.assertEqual(counters.missing_columns, 0)

    def test_missing_face_time_and_other_columns_tolerated(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters()
        # Older builds may omit FaceTime; still emit a record.
        rec = map_app_resource_usage_row(
            {
                "TimeStamp": _OLE_2023_01_01,
                "AppId": 1,
                "UserId": 2,
                "ForegroundCycleTime": 10,
                "BackgroundCycleTime": 20,
            },
            id_map,
            counters,
            system_name="WS-01",
            source_path="synthetic",
            db_state="clean",
        )
        self.assertEqual(rec["srum_table"], SRUM_TABLE_APP_RESOURCE)
        self.assertEqual(rec["foreground_cycle_time"], 10)
        self.assertEqual(rec["background_cycle_time"], 20)
        self.assertIsNone(rec["face_time"])
        self.assertIsNone(rec["foreground_bytes_read"])
        self.assertIsNone(rec["background_num_write_operations"])
        self.assertGreater(counters.missing_columns, 0)

    def test_missing_app_and_user_ids_are_null_not_zero(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters()
        before_missing = counters.missing_columns
        rec = map_app_resource_usage_row(
            {
                "TimeStamp": _OLE_2023_01_01,
                "ForegroundCycleTime": 10,
                "BackgroundCycleTime": 20,
            },
            id_map,
            counters,
            system_name="WS-01",
            source_path="synthetic",
            db_state="clean",
        )
        self.assertEqual(rec["srum_table"], SRUM_TABLE_APP_RESOURCE)
        self.assertIsNone(rec["app_id"])
        self.assertIsNone(rec["app_name"])
        self.assertIsNone(rec["user_id"])
        self.assertIsNone(rec["user_sid"])
        self.assertEqual(rec["foreground_cycle_time"], 10)
        self.assertEqual(counters.unresolved_id, 0)
        self.assertGreaterEqual(counters.missing_columns, before_missing + 2)

    def test_unparseable_app_and_user_ids_are_null_not_zero(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters()
        # Columns present but not coercible to int (as_int → None → resolve).
        rec = map_app_resource_usage_row(
            _app_resource_row(AppId="not-an-id", UserId=b""),
            id_map,
            counters,
            system_name="WS-01",
            source_path="synthetic",
            db_state="clean",
        )
        self.assertEqual(rec["srum_table"], SRUM_TABLE_APP_RESOURCE)
        self.assertIsNone(rec["app_id"])
        self.assertIsNone(rec["app_name"])
        self.assertIsNone(rec["user_id"])
        self.assertIsNone(rec["user_sid"])
        self.assertEqual(counters.unresolved_id, 2)

    def test_corrupt_app_resource_row_counted_and_skipped(self) -> None:
        class _BoomAppReader:
            db_state = "clean"

            def table_names(self) -> list[str]:
                return [TABLE_ID_MAP, TABLE_APP_RESOURCE]

            def iter_rows(self, table_name: str):
                if table_name == TABLE_ID_MAP:
                    yield from _id_map_rows()
                    return
                if table_name == TABLE_APP_RESOURCE:
                    yield _app_resource_row(AutoIncId=1)
                    yield "not-a-dict"
                    yield _app_resource_row(AutoIncId=2, ForegroundCycleTime=9)
                    return
                return
                yield  # pragma: no cover

            def close(self) -> None:
                return None

        outcome = run_srum_parse(
            "synthetic-SRUDB.dat",
            reader=_BoomAppReader(),
            system_name="WS-01",
            source_path="synthetic-SRUDB.dat",
        )
        records = list(outcome.iter_records())
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.counters.corrupt_rows, 1)
        self.assertEqual(outcome.counters.rows_per_table[TABLE_APP_RESOURCE], 2)
        self.assertEqual(len(records), 2)
        self.assertTrue(all(r["srum_table"] == SRUM_TABLE_APP_RESOURCE for r in records))
        self.assertEqual(records[1]["foreground_cycle_time"], 9)


class RoutingTests(unittest.TestCase):
    def test_srudb_names_route_to_srum2es(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("SRUDB.dat", "srudb.DAT", "WS-01_SRUDB.dat"):
                path = Path(tmp) / name
                path.write_bytes(_ese_header())
                decision = route_file(str(path))
                with self.subTest(name=name):
                    self.assertEqual(decision.chosen_parser, "srum2es")
                    self.assertEqual(decision.detected_type, "ese")

    def test_ual_and_webcache_routing_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ual = Path(tmp) / "Current.mdb"
            ual.write_bytes(_ese_header())
            self.assertEqual(route_file(str(ual)).chosen_parser, "ual2es")

            web = Path(tmp) / "WebCacheV01.dat"
            web.write_bytes(_ese_header())
            self.assertEqual(route_file(str(web)).chosen_parser, "browser_activity2es")


class IndexMappingTests(unittest.TestCase):
    def test_mapping_covers_provider_fields_as_numeric_under_unmapped_srum(self) -> None:
        props = SRUMParser().get_index_mapping()["mappings"]["properties"]
        self.assertEqual(props["class_uid"]["type"], "integer")
        self.assertEqual(props["type_uid"]["type"], "long")
        self.assertEqual(props["activity_id"]["type"], "integer")
        self.assertEqual(props["time"]["type"], "long")
        user_props = props["actor"]["properties"]["user"]["properties"]
        self.assertEqual(user_props["uid"]["type"], "keyword")
        self.assertNotIn("name", user_props)  # SRUM emits SID only, not display name
        self.assertIn("name", props["process"]["properties"])

        srum_props = props["unmapped"]["properties"]["srum"]["properties"]
        # Every flat provider key from 2/5 + 3/5 (+ db_state/source_path) is mapped.
        for key in SRUM_UNMAPPED_FIELD_NAMES:
            self.assertIn(key, srum_props, msg=f"missing mapping for unmapped.srum.{key}")
            self.assertIn(key, _SRUM_UNMAPPED_MAPPING)

        long_fields = (
            "app_id",
            "user_id",
            "interface_luid",
            "l2_profile_id",
            "bytes_sent",
            "bytes_received",
            "connected_time",
            "foreground_cycle_time",
            "background_cycle_time",
            "face_time",
            "foreground_bytes_read",
            "foreground_bytes_written",
            "foreground_num_read_operations",
            "foreground_num_write_operations",
            "background_bytes_read",
            "background_bytes_written",
            "background_num_read_operations",
            "background_num_write_operations",
        )
        for key in long_fields:
            self.assertEqual(srum_props[key]["type"], "long", msg=key)

        self.assertEqual(srum_props["srum_table"]["type"], "keyword")
        self.assertEqual(srum_props["db_state"]["type"], "keyword")
        self.assertEqual(srum_props["user_sid"]["type"], "keyword")
        self.assertEqual(srum_props["timestamp"]["type"], "date")
        self.assertEqual(srum_props["connect_start_time"]["type"], "date")


class OcsfMappingTests(unittest.TestCase):
    def test_record_to_ocsf_network_usage_shape(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters()
        flat = map_network_usage_row(
            _network_usage_row(),
            id_map,
            counters,
            system_name="WS-01",
            source_path="media/contoso/WS-01/SRUDB.dat",
            db_state="clean",
        )
        doc = record_to_ocsf(flat)
        self.assertEqual(doc["class_uid"], OCSF_CLASS_UID)
        self.assertEqual(doc["category_uid"], OCSF_CATEGORY_UID)
        self.assertEqual(doc["activity_id"], OCSF_ACTIVITY_ID)
        self.assertEqual(doc["type_uid"], OCSF_TYPE_UID)
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(doc["process"]["name"], "notepad.exe")
        self.assertEqual(doc["process"]["file"]["path"], _APP_PATH)
        self.assertEqual(doc["device"]["name"], "WS-01")
        srum = doc["unmapped"]["srum"]
        self.assertEqual(srum["srum_table"], SRUM_TABLE_NETWORK_USAGE)
        self.assertEqual(srum["bytes_sent"], 1024)
        self.assertEqual(srum["bytes_received"], 2048)
        self.assertEqual(srum["db_state"], "clean")
        self.assertEqual(srum["app_id"], 1)
        self.assertEqual(srum["user_id"], 2)
        self.assertIsInstance(doc["time"], int)

    def test_record_to_ocsf_unresolved_omits_actor_process(self) -> None:
        id_map = build_id_map_from_rows(_id_map_rows())
        counters = SrumParseCounters()
        flat = map_app_resource_usage_row(
            _app_resource_row(AppId=99, UserId=98),
            id_map,
            counters,
            system_name="WS-01",
            source_path="synthetic",
            db_state="dirty",
        )
        doc = record_to_ocsf(flat)
        self.assertNotIn("actor", doc)
        self.assertNotIn("process", doc)
        self.assertEqual(doc["unmapped"]["srum"]["app_id"], 99)
        self.assertIsNone(doc["unmapped"]["srum"]["app_name"])
        self.assertEqual(doc["unmapped"]["srum"]["db_state"], "dirty")
        self.assertEqual(doc["unmapped"]["srum"]["foreground_cycle_time"], 1_000_000)

    def test_sample_json_and_validator_pass(self) -> None:
        import json
        import subprocess

        sample_dir = Path(__file__).resolve().parent / "samples"
        for name in (
            "sample_srum_network_usage_ocsf.json",
            "sample_srum_app_resource_ocsf.json",
            "sample_srum_network_connectivity_ocsf.json",
        ):
            data = json.loads((sample_dir / name).read_text(encoding="utf-8"))
            with self.subTest(sample=name):
                self.assertEqual(data["class_uid"], OCSF_CLASS_UID)
                self.assertEqual(data["activity_id"], OCSF_ACTIVITY_ID)
                self.assertIn("srum", data["unmapped"])
                self.assertIn("srum_table", data["unmapped"]["srum"])

        validator = Path(__file__).resolve().parent / "validate_srum_ocsf.py"
        result = subprocess.run(
            [sys.executable, str(validator), "--no-api"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout={result.stdout!r} stderr={result.stderr!r}",
        )


if __name__ == "__main__":
    unittest.main()
