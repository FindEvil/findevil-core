"""Tests for registry hive discovery grouping."""

from __future__ import annotations

import unittest

from processor.registry_hive_grouping import (
    HiveSource,
    classify_registry_path,
    group_registry_discoveries,
    is_supporting_registry_log_path,
    partition_discoveries,
)


class RegistryHiveGroupingTest(unittest.TestCase):
    def test_classify_primary_regback_old(self) -> None:
        self.assertEqual(
            classify_registry_path("Content/C/Windows/System32/config/SOFTWARE"),
            HiveSource.PRIMARY,
        )
        self.assertEqual(
            classify_registry_path("Content/C/Windows/System32/config/RegBack/SOFTWARE"),
            HiveSource.REGBACK,
        )
        self.assertEqual(
            classify_registry_path("Content/C/Windows/System32/config/SOFTWARE.OLD"),
            HiveSource.OLD,
        )

    def test_supporting_log_paths(self) -> None:
        self.assertTrue(is_supporting_registry_log_path("config/SOFTWARE.LOG1"))
        self.assertTrue(is_supporting_registry_log_path("config/SOFTWARE.LOG2"))
        self.assertTrue(is_supporting_registry_log_path("config/SOFTWARE.LOG"))
        self.assertTrue(is_supporting_registry_log_path("Users/alice/NTUSER.DAT.LOG"))
        self.assertTrue(is_supporting_registry_log_path("config/SYSTEM.OLD.LOG1"))
        self.assertFalse(
            is_supporting_registry_log_path("inetpub/logs/LogFiles/W3SVC1/u_ex250628.log")
        )
        self.assertFalse(is_supporting_registry_log_path("Support/MPLog-20261202-135914.log"))
        self.assertFalse(is_supporting_registry_log_path("config/SOFTWARE"))

    def test_group_registry_discoveries(self) -> None:
        discovered = [
            {
                "scanner": "registry",
                "parser_info": {"parser": "registry"},
                "remote_path": "Content/C/Windows/System32/config/SOFTWARE",
                "full_path": "/data/raw/job_1/Content/C/Windows/System32/config/SOFTWARE",
            },
            {
                "scanner": "registry",
                "parser_info": {"parser": "registry"},
                "remote_path": "Content/C/Windows/System32/config/RegBack/SOFTWARE",
                "full_path": "/data/raw/job_1/Content/C/Windows/System32/config/RegBack/SOFTWARE",
            },
            {
                "scanner": "evtx",
                "parser_info": {"parser": "evtx"},
                "remote_path": "Security.evtx",
                "full_path": "/data/raw/job_1/Security.evtx",
            },
        ]
        non_registry, groups = partition_discoveries(discovered)
        self.assertEqual(len(non_registry), 1)
        self.assertIn("SOFTWARE", groups)
        self.assertIsNotNone(groups["SOFTWARE"].primary)
        self.assertEqual(len(groups["SOFTWARE"].backups), 1)

    def test_backup_sort_prefers_regback_over_old(self) -> None:
        discovered = [
            {
                "scanner": "registry",
                "parser_info": {"parser": "registry"},
                "remote_path": "config/SOFTWARE.OLD",
                "full_path": "/data/raw/config/SOFTWARE.OLD",
            },
            {
                "scanner": "registry",
                "parser_info": {"parser": "registry"},
                "remote_path": "config/RegBack/SOFTWARE",
                "full_path": "/data/raw/config/RegBack/SOFTWARE",
            },
        ]
        groups = group_registry_discoveries(discovered)
        self.assertEqual(
            classify_registry_path(groups["SOFTWARE"].backups[0]["remote_path"]),
            HiveSource.REGBACK,
        )

    def test_duplicate_primary_hive_basenames_are_preserved(self) -> None:
        discovered = [
            {
                "scanner": "registry",
                "parser_info": {"parser": "registry"},
                "remote_path": "Content/C/Users/Alice/NTUSER.DAT",
                "full_path": "/data/raw/Content/C/Users/Alice/NTUSER.DAT",
            },
            {
                "scanner": "registry",
                "parser_info": {"parser": "registry"},
                "remote_path": "Content/C/Users/Bob/NTUSER.DAT",
                "full_path": "/data/raw/Content/C/Users/Bob/NTUSER.DAT",
            },
            {
                "scanner": "evtx",
                "parser_info": {"parser": "evtx"},
                "remote_path": "Security.evtx",
                "full_path": "/data/raw/Security.evtx",
            },
        ]

        non_registry, groups = partition_discoveries(discovered)

        self.assertEqual(len(non_registry), 1)
        primary_paths = {
            group.primary["full_path"] for group in groups.values() if group.primary is not None
        }
        self.assertEqual(
            primary_paths,
            {
                "/data/raw/Content/C/Users/Alice/NTUSER.DAT",
                "/data/raw/Content/C/Users/Bob/NTUSER.DAT",
            },
        )

    def test_ntuser_shellbags_match_is_not_swallowed_by_registry(self) -> None:
        hive_path = "/data/contoso/WS-01/raw/job_78/Content/C/Users/alice/NTUSER.DAT"
        usrclass_path = "/data/contoso/WS-01/raw/job_78/Content/C/Users/alice/UsrClass.dat"
        discovered = [
            {
                "scanner": "registry",
                "parser_info": {"parser": "registry"},
                "remote_path": "Content/C/Users/alice/NTUSER.DAT",
                "full_path": hive_path,
            },
            {
                "scanner": "shellbags",
                "parser_info": {"parser": "shellbags2es"},
                "remote_path": "Content/C/Users/alice/NTUSER.DAT",
                "full_path": hive_path,
                "label": "ShellBags Parser (NTUSER.DAT)",
            },
            {
                "scanner": "shellbags",
                "parser_info": {"parser": "shellbags2es"},
                "remote_path": "Content/C/Users/alice/UsrClass.dat",
                "full_path": usrclass_path,
                "label": "ShellBags Parser (UsrClass.dat)",
            },
        ]

        non_registry, groups = partition_discoveries(discovered)

        self.assertIn("NTUSER.DAT", groups)
        self.assertEqual(groups["NTUSER.DAT"].primary["full_path"], hive_path)
        self.assertEqual(len(non_registry), 2)
        self.assertEqual(
            {(item["parser_info"]["parser"], item["full_path"]) for item in non_registry},
            {
                ("shellbags2es", hive_path),
                ("shellbags2es", usrclass_path),
            },
        )


if __name__ == "__main__":
    unittest.main()
