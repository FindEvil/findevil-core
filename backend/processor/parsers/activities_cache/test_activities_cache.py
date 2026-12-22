"""Activities cache Parse tests (synthetic placeholders only)."""

from __future__ import annotations

import json
import re
import sqlite3
import tempfile
from pathlib import Path

import yaml
from django.test import SimpleTestCase

from processor.browser_db_grouping import is_supporting_browser_db_path
from processor.parsers.activities_cache.activities_cache import (
    classify_record_kind,
    records_from_path,
)
from processor.parsers.activities_cache.activities_cache2es import ActivitiesCacheParser

YAML_PATH = Path(__file__).resolve().parent / "activities_cache.yaml"

START_UNIX_S = 1_705_320_000
START_UNIX_MS = START_UNIX_S * 1000
HOST_DEVICE = "device-host-aaaa"
PHONE_DEVICE = "device-phone-bbbb"
ACTIVITY_GUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
FILE_GUID = "ffffffff-1111-2222-3333-444444444444"
CLIP_GUID = "99999999-8888-7777-6666-555555555555"
OP_GUID = "12345678-1234-1234-1234-1234567890ab"

CHROME_APP_ID = json.dumps(
    [{"application": "chrome.exe", "platform": "windows_win32"}]
)
WORD_APP_ID = json.dumps(
    [{"application": "WINWORD.EXE", "platform": "windows_win32"}]
)
ENGAGED_PAYLOAD = json.dumps(
    {
        "type": "UserEngaged",
        "appDisplayName": "Google Chrome",
        "activeDurationSeconds": 42,
    }
)
FILE_PAYLOAD = json.dumps(
    {
        "type": "UserActivity",
        "appDisplayName": "Word",
        "displayText": "budget.xlsx",
        "contentUri": "file:///C:/Users/alice/Documents/budget.xlsx",
    }
)
CLIPBOARD_JSON = json.dumps([{"content": "contoso password paste", "formatName": "Text"}])


def _alice_db_dir() -> Path:
    tmp = (
        Path(tempfile.mkdtemp())
        / "Users"
        / "alice"
        / "AppData"
        / "Local"
        / "ConnectedDevicesPlatform"
        / "L.alice"
    )
    tmp.mkdir(parents=True)
    return tmp


def _create_win11_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE Activity (
            Id TEXT PRIMARY KEY NOT NULL,
            AppId TEXT NOT NULL,
            ActivityType INTEGER NOT NULL,
            ActivityStatus INTEGER,
            LastModifiedTime INTEGER NOT NULL,
            Payload BLOB,
            PlatformDeviceId TEXT,
            StartTime INTEGER,
            EndTime INTEGER,
            LastModifiedOnClient INTEGER,
            ClipboardPayload BLOB,
            IsLocalOnly INTEGER,
            ETag INTEGER
        );
        CREATE TABLE ActivityOperation (
            Id TEXT PRIMARY KEY NOT NULL,
            OperationType INTEGER NOT NULL,
            AppId TEXT NOT NULL,
            ActivityType INTEGER NOT NULL,
            LastModifiedTime INTEGER NOT NULL,
            Payload BLOB,
            PlatformDeviceId TEXT,
            StartTime INTEGER,
            ClipboardPayload BLOB,
            IsLocalOnly INTEGER,
            ETag INTEGER
        );
        CREATE TABLE Activity_PackageId (
            ActivityId TEXT NOT NULL,
            Platform TEXT NOT NULL,
            PackageName TEXT NOT NULL,
            ExpirationTime INTEGER
        );
        """
    )
    conn.execute(
        """
        INSERT INTO Activity (
            Id, AppId, ActivityType, ActivityStatus, LastModifiedTime, Payload,
            PlatformDeviceId, StartTime, EndTime, LastModifiedOnClient,
            ClipboardPayload, IsLocalOnly, ETag
        ) VALUES (?, ?, 6, 1, ?, ?, ?, ?, ?, ?, NULL, 1, 1)
        """,
        (
            ACTIVITY_GUID,
            CHROME_APP_ID,
            START_UNIX_S,
            ENGAGED_PAYLOAD,
            HOST_DEVICE,
            START_UNIX_S,
            START_UNIX_S + 42,
            START_UNIX_S,
        ),
    )
    conn.execute(
        """
        INSERT INTO Activity (
            Id, AppId, ActivityType, ActivityStatus, LastModifiedTime, Payload,
            PlatformDeviceId, StartTime, EndTime, LastModifiedOnClient,
            ClipboardPayload, IsLocalOnly, ETag
        ) VALUES (?, ?, 5, 1, ?, ?, ?, ?, NULL, ?, NULL, 1, 1)
        """,
        (
            FILE_GUID,
            WORD_APP_ID,
            START_UNIX_S,
            FILE_PAYLOAD,
            HOST_DEVICE,
            START_UNIX_S,
            START_UNIX_S,
        ),
    )
    conn.execute(
        """
        INSERT INTO Activity (
            Id, AppId, ActivityType, ActivityStatus, LastModifiedTime, Payload,
            PlatformDeviceId, StartTime, EndTime, LastModifiedOnClient,
            ClipboardPayload, IsLocalOnly, ETag
        ) VALUES (?, ?, 10, 1, ?, '{}', ?, ?, NULL, ?, ?, 0, 1)
        """,
        (
            CLIP_GUID,
            CHROME_APP_ID,
            START_UNIX_S,
            PHONE_DEVICE,
            START_UNIX_S,
            START_UNIX_S,
            CLIPBOARD_JSON,
        ),
    )
    conn.execute(
        """
        INSERT INTO ActivityOperation (
            Id, OperationType, AppId, ActivityType, LastModifiedTime, Payload,
            PlatformDeviceId, StartTime, ClipboardPayload, IsLocalOnly, ETag
        ) VALUES (?, 3, ?, 6, ?, ?, ?, ?, NULL, 1, 1)
        """,
        (OP_GUID, CHROME_APP_ID, START_UNIX_S, ENGAGED_PAYLOAD, HOST_DEVICE, START_UNIX_S),
    )
    conn.execute(
        """
        INSERT INTO Activity_PackageId (ActivityId, Platform, PackageName, ExpirationTime)
        VALUES (?, 'windows_win32', 'chrome.exe', ?)
        """,
        (ACTIVITY_GUID, START_UNIX_S + 86400),
    )
    conn.commit()
    conn.close()


def _create_win10_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE Activity (
            Id TEXT PRIMARY KEY NOT NULL,
            AppId TEXT NOT NULL,
            ActivityType INTEGER NOT NULL,
            LastModifiedTime INTEGER NOT NULL,
            Payload BLOB,
            StartTime INTEGER
        );
        """
    )
    conn.execute(
        """
        INSERT INTO Activity (Id, AppId, ActivityType, LastModifiedTime, Payload, StartTime)
        VALUES (?, ?, 5, ?, ?, ?)
        """,
        (ACTIVITY_GUID, CHROME_APP_ID, START_UNIX_S, ENGAGED_PAYLOAD, START_UNIX_S),
    )
    conn.commit()
    conn.close()


class ClassifyKindTests(SimpleTestCase):
    def test_clipboard_type(self):
        self.assertEqual(classify_record_kind(10, {}, "paste", ""), "clipboard")

    def test_file_uri_is_content(self):
        self.assertEqual(
            classify_record_kind(
                5,
                {"type": "UserActivity"},
                "",
                "file:///C:/Users/alice/Documents/budget.xlsx",
            ),
            "content_opened",
        )

    def test_user_engaged_is_app(self):
        self.assertEqual(
            classify_record_kind(6, {"type": "UserEngaged"}, "", ""),
            "app_engagement",
        )

    def test_unknown_is_other(self):
        self.assertEqual(classify_record_kind(99, None, "", ""), "other")


class ActivitiesCacheParseTests(SimpleTestCase):
    def test_win11_fixture_kinds_and_identity(self):
        db_dir = _alice_db_dir()
        db = db_dir / "ActivitiesCache.db"
        _create_win11_db(db)
        records = records_from_path(db)
        kinds = {r["unmapped"]["record_kind"] for r in records}
        self.assertIn("app_engagement", kinds)
        self.assertIn("content_opened", kinds)
        self.assertIn("clipboard", kinds)
        by_kind = {r["unmapped"]["record_kind"]: r for r in records if r["unmapped"]["source_table"] == "activity"}
        app = by_kind["app_engagement"]
        self.assertEqual(app["class_uid"], 1007)
        self.assertEqual(app["process"]["name"], "chrome.exe")
        self.assertEqual(app["actor"]["user"]["name"], "alice")
        self.assertTrue(app["unmapped"]["on_host"])
        self.assertEqual(app["time"], START_UNIX_MS)
        content = by_kind["content_opened"]
        self.assertEqual(content["class_uid"], 1001)
        self.assertEqual(content["activity_id"], 2)
        self.assertIn("budget.xlsx", content["file"]["path"])
        clip = by_kind["clipboard"]
        self.assertEqual(clip["unmapped"]["clipboard_text"], "contoso password paste")
        self.assertFalse(clip["unmapped"]["on_host"])
        ops = [r for r in records if r["unmapped"]["source_table"] == "activity_operation"]
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]["unmapped"]["operation_type"], 3)

    def test_win10_schema_without_clipboard_column(self):
        db_dir = _alice_db_dir()
        db = db_dir / "ActivitiesCache.db"
        _create_win10_db(db)
        records = records_from_path(db)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["unmapped"]["record_kind"], "app_engagement")
        self.assertEqual(records[0]["class_uid"], 1007)

    def test_junk_file_named_activities_cache(self):
        db_dir = _alice_db_dir()
        junk = db_dir / "ActivitiesCache.db"
        junk.write_bytes(b"not sqlite")
        self.assertEqual(records_from_path(junk), [])

    def test_scanner_regex_skips_sidecars(self):
        cfg = yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))
        pattern = re.compile(cfg["pattern"])
        self.assertTrue(pattern.search("ActivitiesCache.db"))
        self.assertTrue(pattern.search("activitiescache.db"))
        self.assertFalse(pattern.search("ActivitiesCache.db-wal"))
        self.assertFalse(pattern.search("ActivitiesCache.db-shm"))
        self.assertTrue(is_supporting_browser_db_path("ActivitiesCache.db-wal"))
        self.assertTrue(is_supporting_browser_db_path("ActivitiesCache.db-shm"))
        self.assertFalse(is_supporting_browser_db_path("ActivitiesCache.db"))


class ActivitiesCacheUploaderTests(SimpleTestCase):
    def test_prepare_actions_sets_index_and_envelope(self):
        record = {
            "class_uid": 1007,
            "type_uid": 100701,
            "activity_id": 1,
            "category_uid": 1,
            "severity_id": 1,
            "time": START_UNIX_MS,
            "process": {"name": "chrome.exe"},
            "unmapped": {
                "record_kind": "app_engagement",
                "on_host": True,
                "source_table": "activity",
                "activity_id": ACTIVITY_GUID,
            },
            "device": {"name": "unknown", "type_id": 0},
        }
        actions = ActivitiesCacheParser().prepare_actions(
            json.dumps(record), "Acme", "WS-01"
        )
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["_index"], "activities_cache")
        source = actions[0]["_source"]
        self.assertEqual(source["type"], "activities_cache")
        self.assertEqual(source["case_name"], "Acme")
        self.assertEqual(source["system_name"], "WS-01")
        self.assertEqual(source["device"]["name"], "WS-01")
        self.assertTrue(source["@timestamp"].startswith("2024-01-15"))
