"""Unit tests for MemProcFS module allowlist (#516 spike)."""

from __future__ import annotations

from django.test import SimpleTestCase

from processor.memory_engine import (
    MEMPROCFS_MODULE_ALLOWLIST,
    assert_module_allowlisted,
    build_vmm_argv,
)


class MemoryEngineAllowlistTests(SimpleTestCase):
    def test_allowlist_covers_four_kinds_only(self) -> None:
        self.assertEqual(
            MEMPROCFS_MODULE_ALLOWLIST,
            frozenset({"process", "network", "module", "suspicious"}),
        )

    def test_assert_accepts_allowlisted(self) -> None:
        self.assertEqual(assert_module_allowlisted("process"), "process")
        self.assertEqual(assert_module_allowlisted("NETWORK"), "network")
        self.assertEqual(assert_module_allowlisted("module"), "module")
        self.assertEqual(assert_module_allowlisted("SUSPICIOUS"), "suspicious")

    def test_assert_rejects_credential_and_unknown(self) -> None:
        with self.assertRaises(ValueError):
            assert_module_allowlisted("credential")
        with self.assertRaises(ValueError):
            assert_module_allowlisted("strings")
        with self.assertRaises(ValueError):
            assert_module_allowlisted("")

    def test_build_vmm_argv_offline_default(self) -> None:
        argv = build_vmm_argv("/tmp/contoso-ws-01.raw")
        self.assertEqual(argv[0:2], ["-device", "/tmp/contoso-ws-01.raw"])
        self.assertIn("-disable-python", argv)
        self.assertIn("-disable-yara", argv)
        self.assertIn("-disable-yara-builtin", argv)
        self.assertIn("-disable-symbolserver", argv)
        self.assertNotIn("-mount", argv)

    def test_build_vmm_argv_online_symbols(self) -> None:
        argv = build_vmm_argv("/tmp/contoso-ws-01.raw", online_symbols=True)
        self.assertNotIn("-disable-symbolserver", argv)
        self.assertIn("-disable-python", argv)

    def test_build_vmm_argv_requires_device(self) -> None:
        with self.assertRaises(ValueError):
            build_vmm_argv("")
