"""Browser activity Parse tests (synthetic placeholders only)."""

from __future__ import annotations

import json
import re
import sqlite3
import struct
from pathlib import Path

import yaml
from django.test import SimpleTestCase

from processor.browser_db_grouping import is_supporting_browser_db_path
from processor.parsers.browser_activity.browser_activity import records_from_path
from processor.parsers.browser_activity.browser_activity2es import BrowserActivityParser

YAML_PATH = Path(__file__).resolve().parent / "browser_activity.yaml"

# 2024-01-15 12:00:00 UTC
VISIT_UNIX_S = 1_705_320_000
VISIT_UNIX_MS = VISIT_UNIX_S * 1000
WEBKIT_US = VISIT_UNIX_S * 1_000_000 + 11_644_473_600_000_000
FIREFOX_US = VISIT_UNIX_S * 1_000_000
SAFARI_COCOA_S = float(VISIT_UNIX_S - 978_307_200)


def _write_chromium_history(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE urls (
            id INTEGER PRIMARY KEY,
            url TEXT,
            title TEXT,
            visit_count INTEGER,
            typed_count INTEGER,
            last_visit_time INTEGER,
            hidden INTEGER
        );
        CREATE TABLE visits (
            id INTEGER PRIMARY KEY,
            url INTEGER,
            visit_time INTEGER,
            from_visit INTEGER,
            transition INTEGER,
            visit_duration INTEGER
        );
        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY,
            current_path TEXT,
            target_path TEXT,
            start_time INTEGER,
            received_bytes INTEGER,
            total_bytes INTEGER,
            state INTEGER,
            tab_url TEXT
        );
        CREATE TABLE keyword_search_terms (
            keyword_id INTEGER,
            url_id INTEGER,
            term TEXT,
            normalized_term TEXT
        );
        """
    )
    conn.execute(
        "INSERT INTO urls VALUES (1, ?, 'Mail', 1, 1, ?, 0)",
        ("https://intranet.contoso.com/owa", WEBKIT_US),
    )
    conn.execute(
        "INSERT INTO visits VALUES (1, 1, ?, 0, 1, 0)",
        (WEBKIT_US,),
    )
    conn.execute(
        "INSERT INTO urls VALUES (2, ?, 'frame', 1, 0, ?, 0)",
        ("https://intranet.contoso.com/widget", WEBKIT_US),
    )
    conn.execute(
        "INSERT INTO visits VALUES (2, 2, ?, 0, 3, 0)",
        (WEBKIT_US,),
    )
    conn.execute(
        "INSERT INTO downloads (id, target_path, start_time, received_bytes, total_bytes, state, tab_url) "
        "VALUES (1, ?, ?, 100, 100, 1, ?)",
        (
            r"C:\Users\alice\Downloads\report.pdf",
            WEBKIT_US,
            "https://intranet.contoso.com/report.pdf",
        ),
    )
    conn.execute(
        "INSERT INTO urls VALUES (3, ?, 'search', 1, 0, ?, 0)",
        ("https://www.bing.com/search?q=contoso+vpn", WEBKIT_US),
    )
    conn.execute("INSERT INTO keyword_search_terms VALUES (1, 3, 'contoso vpn', 'contoso vpn')")
    conn.commit()
    conn.close()


def _write_firefox_places(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE moz_places (
            id INTEGER PRIMARY KEY,
            url TEXT,
            title TEXT,
            visit_count INTEGER,
            hidden INTEGER,
            typed INTEGER,
            last_visit_date INTEGER
        );
        CREATE TABLE moz_historyvisits (
            id INTEGER PRIMARY KEY,
            from_visit INTEGER,
            place_id INTEGER,
            visit_date INTEGER,
            visit_type INTEGER
        );
        CREATE TABLE moz_inputhistory (
            place_id INTEGER,
            input TEXT,
            use_count INTEGER
        );
        """
    )
    conn.execute(
        "INSERT INTO moz_places VALUES (1, ?, 'Mail', 1, 0, 1, ?)",
        ("https://intranet.contoso.com/owa", FIREFOX_US),
    )
    conn.execute(
        "INSERT INTO moz_historyvisits VALUES (1, 0, 1, ?, 2)",
        (FIREFOX_US,),
    )
    conn.execute("INSERT INTO moz_inputhistory VALUES (1, 'contoso vpn', 3)")
    conn.commit()
    conn.close()


def _write_safari_history(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE history_items (
            id INTEGER PRIMARY KEY,
            url TEXT,
            visit_count INTEGER
        );
        CREATE TABLE history_visits (
            id INTEGER PRIMARY KEY,
            history_item INTEGER,
            visit_time REAL,
            title TEXT,
            load_successful INTEGER,
            origin INTEGER
        );
        """
    )
    conn.execute(
        "INSERT INTO history_items VALUES (1, ?, 1)",
        ("https://intranet.contoso.com/owa",),
    )
    conn.execute(
        "INSERT INTO history_visits VALUES (1, 1, ?, 'Mail', 1, 0)",
        (SAFARI_COCOA_S,),
    )
    conn.commit()
    conn.close()


class BrowserActivityChromiumTests(SimpleTestCase):
    def test_history_emits_visit_download_and_typed_search(self):
        tmp = (
            Path(self._tmp_dir())
            / "Users"
            / "alice"
            / "AppData"
            / "Local"
            / "Google"
            / "Chrome"
            / "User Data"
            / "Default"
        )
        tmp.mkdir(parents=True)
        history = tmp / "History"
        _write_chromium_history(history)

        records = records_from_path(history)
        kinds = sorted(r["unmapped"]["record_kind"] for r in records)
        self.assertEqual(kinds, ["download", "typed_search", "visit", "visit"])

        visits = [r for r in records if r["unmapped"]["record_kind"] == "visit"]
        typed = next(r for r in visits if r["unmapped"]["visit_type"] == "typed")
        self.assertEqual(typed["class_uid"], 4002)
        self.assertEqual(typed["type_uid"], 400204)
        self.assertEqual(typed["http_request"]["url"]["url"], "https://intranet.contoso.com/owa")
        self.assertEqual(typed["time"], VISIT_UNIX_MS)
        self.assertEqual(typed["actor"]["user"]["name"], "alice")
        self.assertEqual(typed["unmapped"]["browser_engine"], "chromium")
        self.assertEqual(typed["unmapped"]["browser_product"], "chrome")
        self.assertEqual(typed["unmapped"]["browser_profile"], "Default")

        subframe = next(r for r in visits if r["unmapped"]["visit_type"] == "auto_subframe")
        self.assertEqual(
            subframe["http_request"]["url"]["url"],
            "https://intranet.contoso.com/widget",
        )

        download = next(r for r in records if r["unmapped"]["record_kind"] == "download")
        self.assertEqual(download["class_uid"], 1001)
        self.assertEqual(download["type_uid"], 100101)
        self.assertEqual(download["unmapped"]["download_state"], "complete")
        self.assertTrue(download["file"]["path"].endswith("report.pdf"))

        search = next(r for r in records if r["unmapped"]["record_kind"] == "typed_search")
        self.assertEqual(search["class_uid"], 4002)
        self.assertEqual(search["unmapped"]["query"], "contoso vpn")
        self.assertNotEqual(search["unmapped"]["record_kind"], "visit")

    def test_junk_history_emits_nothing(self):
        junk = Path(self._tmp_dir()) / "History"
        junk.write_bytes(b"not sqlite")
        self.assertEqual(records_from_path(junk), [])

    def _tmp_dir(self) -> str:
        import tempfile

        return tempfile.mkdtemp()


class BrowserActivityFirefoxTests(SimpleTestCase):
    def test_places_emits_visit_and_typed_search(self):
        import tempfile

        tmp = (
            Path(tempfile.mkdtemp())
            / "Users"
            / "alice"
            / "AppData"
            / "Roaming"
            / "Mozilla"
            / "Firefox"
            / "Profiles"
            / "abcd.default"
        )
        tmp.mkdir(parents=True)
        places = tmp / "places.sqlite"
        _write_firefox_places(places)
        records = records_from_path(places)
        kinds = {r["unmapped"]["record_kind"] for r in records}
        self.assertEqual(kinds, {"visit", "typed_search"})
        visit = next(r for r in records if r["unmapped"]["record_kind"] == "visit")
        self.assertEqual(visit["unmapped"]["browser_engine"], "firefox")
        self.assertEqual(visit["unmapped"]["visit_type"], "typed")
        self.assertEqual(visit["time"], VISIT_UNIX_MS)
        search = next(r for r in records if r["unmapped"]["record_kind"] == "typed_search")
        self.assertEqual(search["unmapped"]["query"], "contoso vpn")


class BrowserActivitySafariTests(SimpleTestCase):
    def test_history_db_emits_visit(self):
        import tempfile

        tmp = Path(tempfile.mkdtemp()) / "Users" / "alice" / "Library" / "Safari"
        tmp.mkdir(parents=True)
        db = tmp / "History.db"
        _write_safari_history(db)
        records = records_from_path(db)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["unmapped"]["record_kind"], "visit")
        self.assertEqual(rec["unmapped"]["browser_engine"], "safari")
        self.assertEqual(rec["http_request"]["url"]["url"], "https://intranet.contoso.com/owa")
        self.assertEqual(rec["time"], VISIT_UNIX_MS)
        self.assertEqual(rec["actor"]["user"]["name"], "alice")


class BrowserActivitySupportAndScannerTests(SimpleTestCase):
    def test_wal_and_shm_are_supporting_files(self):
        self.assertTrue(
            is_supporting_browser_db_path(
                r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\History-wal"
            )
        )
        self.assertTrue(is_supporting_browser_db_path("places.sqlite-shm"))
        self.assertTrue(is_supporting_browser_db_path("History.db-journal"))
        self.assertFalse(is_supporting_browser_db_path("History"))
        self.assertFalse(is_supporting_browser_db_path("places.sqlite"))
        self.assertFalse(is_supporting_browser_db_path("WebCacheV01.dat"))

    def test_scanner_matches_db_basenames_not_sidecars(self):
        config = yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))
        pattern = re.compile(config["pattern"])
        self.assertTrue(pattern.search("History"))
        self.assertTrue(pattern.search("Archived History"))
        self.assertTrue(pattern.search("places.sqlite"))
        self.assertTrue(pattern.search("History.db"))
        self.assertTrue(pattern.search("WebCacheV01.dat"))
        self.assertTrue(pattern.search("WebCacheV24.dat"))
        self.assertFalse(pattern.search("History-wal"))
        self.assertFalse(pattern.search("places.sqlite-shm"))
        self.assertTrue(pattern.search("Cookies"))
        self.assertTrue(pattern.search("Login Data"))
        self.assertTrue(pattern.search("Media History"))
        self.assertTrue(pattern.search("Current Session"))
        self.assertTrue(pattern.search("cookies.sqlite"))
        self.assertTrue(pattern.search("logins.json"))
        self.assertTrue(pattern.search("sessionstore.jsonlz4"))
        self.assertTrue(pattern.search("Cookies.binarycookies"))
        self.assertTrue(pattern.search("Tabs_123"))
        self.assertFalse(pattern.search("Cookies-wal"))
        self.assertFalse(pattern.search("key4.db"))


class BrowserActivityUploaderTests(SimpleTestCase):
    def test_prepare_actions_sets_index_and_envelope(self):
        import json

        record = {
            "class_uid": 4002,
            "type_uid": 400204,
            "activity_id": 4,
            "category_uid": 4,
            "severity_id": 1,
            "time": VISIT_UNIX_MS,
            "http_request": {"url": {"url": "https://intranet.contoso.com/owa"}},
            "unmapped": {
                "record_kind": "visit",
                "browser_engine": "chromium",
                "browser_profile": "Default",
            },
            "device": {"name": "unknown", "type_id": 0},
        }
        actions = BrowserActivityParser().prepare_actions(json.dumps(record), "Acme", "WS-01")
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["_index"], "browser_activity")
        source = actions[0]["_source"]
        self.assertEqual(source["type"], "browser_activity")
        self.assertEqual(source["case_name"], "Acme")
        self.assertEqual(source["system_name"], "WS-01")
        self.assertEqual(source["device"]["name"], "WS-01")
        self.assertTrue(source["@timestamp"].startswith("2024-01-15"))
        self.assertRegex(actions[0]["_id"], r"^[0-9a-f]{64}$")

    def test_prepare_actions_hashes_long_urls_under_es_id_limit(self):
        import hashlib
        import json

        url = "https://intranet.contoso.com/app?" + ("A" * 2000)
        record = {
            "class_uid": 4002,
            "type_uid": 400204,
            "activity_id": 4,
            "category_uid": 4,
            "severity_id": 1,
            "time": VISIT_UNIX_MS,
            "http_request": {"url": {"url": url}},
            "unmapped": {
                "record_kind": "visit",
                "browser_engine": "chromium",
                "browser_profile": "Default",
            },
            "device": {"name": "unknown", "type_id": 0},
        }
        actions = BrowserActivityParser().prepare_actions(json.dumps(record), "Acme", "WS-01")
        doc_id = actions[0]["_id"]
        self.assertEqual(len(doc_id), 64)
        self.assertLessEqual(len(doc_id.encode("utf-8")), 512)
        expected = hashlib.sha256(
            f"Acme|WS-01|visit|chromium|Default|{url}|{VISIT_UNIX_MS}".encode("utf-8")
        ).hexdigest()
        self.assertEqual(doc_id, expected)


class BrowserActivityCookieLoginSessionMediaTests(SimpleTestCase):
    def test_chromium_cookies_omit_encrypted_blob(self):
        import tempfile

        tmp = (
            Path(tempfile.mkdtemp())
            / "Users"
            / "alice"
            / "AppData"
            / "Local"
            / "Google"
            / "Chrome"
            / "User Data"
            / "Default"
        )
        tmp.mkdir(parents=True)
        db = tmp / "Cookies"
        conn = sqlite3.connect(db)
        conn.execute(
            """
            CREATE TABLE cookies (
                creation_utc INTEGER,
                host_key TEXT,
                name TEXT,
                value TEXT,
                path TEXT,
                is_secure INTEGER,
                is_httponly INTEGER,
                encrypted_value BLOB
            )
            """
        )
        conn.execute(
            "INSERT INTO cookies VALUES (?, ?, ?, ?, ?, 1, 1, ?)",
            (WEBKIT_US, "intranet.contoso.com", "SID", "", "/", b"\x01\x02encrypted"),
        )
        conn.commit()
        conn.close()
        records = records_from_path(db)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["unmapped"]["record_kind"], "cookie")
        self.assertEqual(rec["unmapped"]["cookie_name"], "SID")
        self.assertTrue(rec["unmapped"].get("value_encrypted"))
        self.assertNotIn("cookie_value", rec["unmapped"])
        dumped = json.dumps(rec)
        self.assertNotIn("\\u0001\\u0002", dumped)

    def test_chromium_saved_login_omits_password(self):
        import tempfile

        tmp = (
            Path(tempfile.mkdtemp())
            / "Users"
            / "alice"
            / "AppData"
            / "Local"
            / "Google"
            / "Chrome"
            / "User Data"
            / "Default"
        )
        tmp.mkdir(parents=True)
        db = tmp / "Login Data"
        conn = sqlite3.connect(db)
        conn.execute(
            """
            CREATE TABLE logins (
                origin_url TEXT,
                username_value TEXT,
                password_value BLOB,
                date_created INTEGER,
                date_last_used INTEGER
            )
            """
        )
        conn.execute(
            "INSERT INTO logins VALUES (?, ?, ?, ?, ?)",
            (
                "https://intranet.contoso.com/owa",
                "alice",
                b"secret-password-bytes",
                WEBKIT_US,
                WEBKIT_US,
            ),
        )
        conn.commit()
        conn.close()
        records = records_from_path(db)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["unmapped"]["record_kind"], "saved_login")
        self.assertEqual(rec["unmapped"]["username"], "alice")
        self.assertTrue(rec["unmapped"]["password_present"])
        dumped = json.dumps(rec)
        self.assertNotIn("secret-password-bytes", dumped)
        self.assertNotIn("password_value", dumped)

    def test_chromium_media_history_playback(self):
        import tempfile

        tmp = (
            Path(tempfile.mkdtemp())
            / "Users"
            / "alice"
            / "AppData"
            / "Local"
            / "Google"
            / "Chrome"
            / "User Data"
            / "Default"
        )
        tmp.mkdir(parents=True)
        db = tmp / "Media History"
        conn = sqlite3.connect(db)
        conn.executescript(
            """
            CREATE TABLE origin (id INTEGER PRIMARY KEY, origin TEXT);
            CREATE TABLE playback (
                id INTEGER PRIMARY KEY,
                origin_id INTEGER,
                url TEXT,
                watch_time_s INTEGER,
                last_updated_time_s INTEGER
            );
            """
        )
        conn.execute("INSERT INTO origin VALUES (1, 'https://video.contoso.com')")
        conn.execute(
            "INSERT INTO playback VALUES (1, 1, ?, 90, ?)",
            ("https://video.contoso.com/watch?v=1", VISIT_UNIX_S),
        )
        conn.commit()
        conn.close()
        records = records_from_path(db)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["unmapped"]["record_kind"], "media_playback")
        self.assertEqual(rec["http_request"]["url"]["url"], "https://video.contoso.com/watch?v=1")
        self.assertEqual(rec["unmapped"]["watch_time_s"], 90)
        self.assertEqual(rec["time"], VISIT_UNIX_MS)

    def test_chromium_snss_session_tabs(self):
        import tempfile

        tmp = (
            Path(tempfile.mkdtemp())
            / "Users"
            / "alice"
            / "AppData"
            / "Local"
            / "Google"
            / "Chrome"
            / "User Data"
            / "Default"
        )
        tmp.mkdir(parents=True)
        session = tmp / "Current Session"
        session.write_bytes(
            b"SNSS" + (1).to_bytes(4, "little") + b"https://intranet.contoso.com/owa\x00"
        )
        records = records_from_path(session)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["unmapped"]["record_kind"], "session_tab")
        self.assertEqual(rec["http_request"]["url"]["url"], "https://intranet.contoso.com/owa")
        self.assertEqual(rec["unmapped"]["browser_profile"], "Default")

    def test_firefox_cookies_and_logins_and_sessionstore(self):
        import tempfile

        tmp = (
            Path(tempfile.mkdtemp())
            / "Users"
            / "alice"
            / "AppData"
            / "Roaming"
            / "Mozilla"
            / "Firefox"
            / "Profiles"
            / "abcd.default"
        )
        tmp.mkdir(parents=True)
        cookies = tmp / "cookies.sqlite"
        conn = sqlite3.connect(cookies)
        conn.execute(
            """
            CREATE TABLE moz_cookies (
                id INTEGER PRIMARY KEY,
                name TEXT,
                value TEXT,
                host TEXT,
                path TEXT,
                isSecure INTEGER,
                isHttpOnly INTEGER,
                lastAccessed INTEGER,
                creationTime INTEGER
            )
            """
        )
        conn.execute(
            "INSERT INTO moz_cookies VALUES (1, 'SID', 'placeholder', '.contoso.com', '/', 1, 1, ?, ?)",
            (FIREFOX_US, FIREFOX_US),
        )
        conn.commit()
        conn.close()
        cookie_records = records_from_path(cookies)
        self.assertEqual(cookie_records[0]["unmapped"]["record_kind"], "cookie")
        self.assertEqual(cookie_records[0]["unmapped"]["cookie_value"], "placeholder")

        logins = tmp / "logins.json"
        logins.write_text(
            json.dumps(
                {
                    "logins": [
                        {
                            "hostname": "https://intranet.contoso.com",
                            "encryptedUsername": "AAAA",
                            "encryptedPassword": "BBBB",
                            "timeCreated": VISIT_UNIX_MS,
                            "timeLastUsed": VISIT_UNIX_MS,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        login_records = records_from_path(logins)
        self.assertEqual(login_records[0]["unmapped"]["record_kind"], "saved_login")
        dumped = json.dumps(login_records[0])
        self.assertNotIn("BBBB", dumped)
        self.assertNotIn("encryptedPassword", dumped)

        store = tmp / "sessionstore.jsonlz4"
        store.write_text(
            json.dumps(
                {
                    "windows": [
                        {
                            "tabs": [
                                {
                                    "index": 1,
                                    "entries": [
                                        {
                                            "url": "https://intranet.contoso.com/owa",
                                            "title": "Mail",
                                        }
                                    ],
                                }
                            ]
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        tabs = records_from_path(store)
        self.assertEqual(tabs[0]["unmapped"]["record_kind"], "session_tab")
        self.assertEqual(tabs[0]["http_request"]["url"]["url"], "https://intranet.contoso.com/owa")

    def test_chromium_network_cookies_use_profile_folder(self):
        import tempfile

        tmp = (
            Path(tempfile.mkdtemp())
            / "Users"
            / "alice"
            / "AppData"
            / "Local"
            / "Google"
            / "Chrome"
            / "User Data"
            / "Default"
            / "Network"
        )
        tmp.mkdir(parents=True)
        db = tmp / "Cookies"
        conn = sqlite3.connect(db)
        conn.execute(
            """
            CREATE TABLE cookies (
                creation_utc INTEGER,
                host_key TEXT,
                name TEXT,
                value TEXT,
                path TEXT,
                is_secure INTEGER,
                is_httponly INTEGER
            )
            """
        )
        conn.execute(
            "INSERT INTO cookies VALUES (?, ?, ?, ?, ?, 0, 0)",
            (WEBKIT_US, "intranet.contoso.com", "SID", "placeholder", "/"),
        )
        conn.commit()
        conn.close()
        records = records_from_path(db)
        self.assertEqual(records[0]["unmapped"]["browser_profile"], "Default")
        self.assertEqual(records[0]["unmapped"]["cookie_value"], "placeholder")

    def test_safari_binarycookies_emits_cookie(self):
        import tempfile

        tmp = Path(tempfile.mkdtemp()) / "Users" / "alice" / "Library" / "Cookies"
        tmp.mkdir(parents=True)
        path = tmp / "Cookies.binarycookies"
        host = b"intranet.contoso.com\x00"
        name = b"SID\x00"
        cookie_path = b"/\x00"
        value = b"placeholder\x00"
        header_size = 56
        url_off = header_size
        name_off = url_off + len(host)
        path_off = name_off + len(name)
        value_off = path_off + len(cookie_path)
        payload = host + name + cookie_path + value
        size = header_size + len(payload)
        cookie = bytearray(size)
        cookie[0:4] = size.to_bytes(4, "little")
        cookie[16:20] = url_off.to_bytes(4, "little")
        cookie[20:24] = name_off.to_bytes(4, "little")
        cookie[24:28] = path_off.to_bytes(4, "little")
        cookie[28:32] = value_off.to_bytes(4, "little")
        struct.pack_into("<d", cookie, 40, SAFARI_COCOA_S)
        cookie[56:] = payload
        cookie_off = 12
        page = bytearray(cookie_off + size)
        page[0:4] = (0x00000100).to_bytes(4, "big")
        page[4:8] = (1).to_bytes(4, "big")
        page[8:12] = cookie_off.to_bytes(4, "little")
        page[12:] = cookie
        page_offset = 12
        path.write_bytes(b"cook" + (1).to_bytes(4, "big") + page_offset.to_bytes(4, "big") + page)
        records = records_from_path(path)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["unmapped"]["record_kind"], "cookie")
        self.assertEqual(rec["unmapped"]["cookie_name"], "SID")
        self.assertEqual(rec["unmapped"]["cookie_host"], "intranet.contoso.com")
        self.assertEqual(rec["unmapped"]["cookie_value"], "placeholder")
        self.assertEqual(rec["unmapped"]["browser_product"], "safari")
        self.assertEqual(rec["actor"]["user"]["name"], "alice")
