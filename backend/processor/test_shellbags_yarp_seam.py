"""ShellBags → YARP reader seam (#405) and recovery flags (#406).

Public samples only. Covers: subprocess CLI import (Docker-style), truncated
hive partial output, hive opens through the registry_recovery seam, deleted
BagMRU recovery flags, dirty-hive log replay, and NTUSER log siblings.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.registry.hive_reader import HiveHandle, open_hive
from processor.parsers.registry.registry_recovery import (
    discover_transaction_logs,
    open_hive_with_recovery,
)
from processor.parsers.shellitems.shellbags import shellbags as shellbags_mod
from processor.parsers.shellitems.shellbags.public_samples.golden_diff import (
    SHELLBAGS_CLI,
    SampleFetchError,
    _shellbags_cli_env,
    ensure_sample,
    list_samples,
    run_shellbags_jsonl,
)


def _in_ci() -> bool:
    return bool(os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"))


def _first_public_sample_hive() -> tuple[Path, dict]:
    samples = list_samples()
    if not samples:
        raise unittest.SkipTest("no public ShellBags samples in manifest")
    sample = samples[0]
    try:
        return ensure_sample(sample), sample
    except SampleFetchError as exc:
        message = (
            f"public ShellBags sample {sample['id']} unavailable (offline or fetch failed): {exc}"
        )
        if _in_ci():
            raise AssertionError(message) from exc
        raise unittest.SkipTest(message) from exc


class ShellBagsYarpSeamImportTests(SimpleTestCase):
    def test_shellbags_does_not_import_legacy_registry_package_at_runtime(self):
        """Behavioral guard: loading shellbags must not pull in the ``Registry`` package."""
        # Drop any prior Registry import so the check is about this load path.
        for name in list(sys.modules):
            if name == "Registry" or name.startswith("Registry."):
                del sys.modules[name]

        import importlib

        importlib.reload(shellbags_mod)

        registry_modules = [
            name for name in sys.modules if name == "Registry" or name.startswith("Registry.")
        ]
        self.assertEqual(
            registry_modules,
            [],
            f"shellbags must not import the Registry package; found {registry_modules}",
        )
        self.assertTrue(callable(shellbags_mod.open_hive))
        self.assertTrue(
            shellbags_mod.open_hive.__module__.endswith("hive_reader"),
            shellbags_mod.open_hive.__module__,
        )


class ShellBagsYarpSeamCliTests(SimpleTestCase):
    def test_subprocess_cli_like_backend_image_yields_jsonl(self):
        """Run shellbags.py as shellbags2es does: sys.executable + PYTHONPATH."""
        hive, sample = _first_public_sample_hive()
        env = _shellbags_cli_env()

        with tempfile.TemporaryDirectory(prefix="shellbags-seam-cli-") as tmp:
            work = Path(tmp)
            dest = work / sample["stable_basename"]
            shutil.copy2(hive, dest)
            proc = subprocess.run(
                [sys.executable, str(SHELLBAGS_CLI), str(dest), "-o", "jsonl"],
                capture_output=True,
                text=True,
                check=False,
                cwd=tmp,
                env=env,
            )

        self.assertEqual(
            proc.returncode,
            0,
            f"shellbags.py subprocess failed rc={proc.returncode}\n"
            f"stderr:\n{proc.stderr}\nstdout head:\n{proc.stdout[:500]}",
        )
        records = []
        for line_no, line in enumerate(proc.stdout.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                self.fail(f"invalid JSONL line {line_no}: {exc}: {line[:200]!r}")
        self.assertGreater(
            len(records),
            0,
            f"expected ShellBag JSONL from {sample['id']}; stderr={proc.stderr!r}",
        )
        self.assertEqual(records[0].get("class_uid"), 1001)

    def test_synthetic_truncated_hive_no_crash_one_warning_partial(self):
        """Truncated flag + walkable hive: one warning and non-empty JSONL (#405 AC3).

        Real YARP ``RegistryHiveTruncated`` has no ``find_key``, so a severe
        byte-cut of a public hive only yields empty output. Use a synthetic
        truncated fixture that wraps a real public hive (find_key still works)
        with ``is_truncated=True`` so CLI emit warns once and still prints bags.
        """
        hive, sample = _first_public_sample_hive()

        @contextmanager
        def _truncated_but_walkable(_path):
            # Real YARP hive (find_key works) with truncated flag forced on.
            with open_hive_with_recovery(hive) as (raw_hive, _trunc, recovered):
                yield HiveHandle(
                    raw_hive,
                    is_truncated=True,
                    recovered_from_logs=bool(recovered),
                )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            tempfile.NamedTemporaryFile(suffix=".dat") as tmp_hive,
            patch.object(shellbags_mod, "open_hive", _truncated_but_walkable),
            patch.object(shellbags_mod.sys, "argv", ["shellbags.py", tmp_hive.name, "-o", "jsonl"]),
            patch("sys.stdout", stdout),
            patch("sys.stderr", stderr),
        ):
            code = shellbags_mod.main()

        self.assertEqual(code, 0, stderr.getvalue())
        warning_lines = [
            ln
            for ln in stderr.getvalue().splitlines()
            if "truncated" in ln.lower() or "corrupt" in ln.lower()
        ]
        self.assertEqual(
            len(warning_lines),
            1,
            f"expected exactly one truncated/corrupt warning; stderr={stderr.getvalue()!r}",
        )
        records = []
        for line_no, line in enumerate(stdout.getvalue().splitlines(), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                self.fail(f"invalid JSONL line {line_no}: {exc}")
        self.assertGreater(
            len(records),
            0,
            "truncated-but-walkable fixture must emit non-empty partial JSONL",
        )
        self.assertEqual(records[0].get("class_uid"), 1001)

    def test_deleted_bagmru_entries_marked_is_deleted(self):
        """ez-usrclass-deleted-bags emits scanner-recovered BagMRU with is_deleted."""
        samples = {s["id"]: s for s in list_samples()}
        sample = samples.get("ez-usrclass-deleted-bags")
        if sample is None:
            self.skipTest("ez-usrclass-deleted-bags not in manifest")
        try:
            hive = ensure_sample(sample)
        except SampleFetchError as exc:
            message = f"public sample unavailable: {exc}"
            if _in_ci():
                self.fail(message)
            self.skipTest(message)

        records = run_shellbags_jsonl(hive, stable_basename=sample["stable_basename"])
        self.assertTrue(records)
        for record in records:
            self.assertIn("is_deleted", record)
            self.assertIn("recovered_from_logs", record)
            self.assertFalse(record["recovered_from_logs"])
            unmapped = record.get("unmapped") or {}
            self.assertEqual(unmapped.get("is_deleted"), record["is_deleted"])
            self.assertEqual(
                unmapped.get("recovered_from_logs"),
                record["recovered_from_logs"],
            )

        deleted = [r for r in records if r.get("is_deleted")]
        active = [r for r in records if not r.get("is_deleted")]
        self.assertGreaterEqual(len(active), 4)
        self.assertGreater(
            len(deleted),
            0,
            "expected at least one scanner/remnant BagMRU entry with is_deleted",
        )
        deleted_names = {((r.get("file") or {}).get("name") or "").lower() for r in deleted}
        self.assertTrue(
            deleted_names & {"windows update", "system and security"},
            f"expected known deleted bag names; got {sorted(deleted_names)}",
        )
        # Scanner-only keys (BagMRU\\1\\…) are not in the live nav map on this
        # public sample, so navigation paths must be marked unresolved — not a
        # misleading Desktop\\… prefix.
        unresolved = [
            r
            for r in deleted
            if str((r.get("unmapped") or {}).get("navigation_path") or "").startswith(
                "(unresolved)"
            )
            or str((r.get("file") or {}).get("path") or "").startswith("(unresolved)")
        ]
        self.assertGreater(
            len(unresolved),
            0,
            "expected scanner-recovered bags without live parents to use (unresolved) path prefix",
        )

    def test_public_dirty_hive_sets_recovered_from_logs_via_open_hive(self):
        """No public dirty BagMRU+logs sample: assert open/replay on museum Amcache.

        Spec v2 / #406 AC2: if no public dirty hive with BagMRU exists, test the
        open/replay path on a public dirty hive and document that in the PR.
        """
        hive_path, log1_path, log2_path = _ensure_museum_win11_amcache_dirty()
        with tempfile.TemporaryDirectory(prefix="shellbags-dirty-") as tmp:
            work = Path(tmp)
            dest = work / "Amcache.hve"
            shutil.copy2(hive_path, dest)
            shutil.copy2(log1_path, work / "Amcache.hve.LOG1")
            shutil.copy2(log2_path, work / "Amcache.hve.LOG2")

            discovered = discover_transaction_logs(dest)
            self.assertTrue(discovered.log1_path)
            self.assertTrue(discovered.log2_path)

            with open_hive(dest) as handle:
                self.assertTrue(
                    handle.recovered_from_logs,
                    "expected YARP recover_auto to set recovered_from_logs on "
                    "public dirty Amcache + LOG1/LOG2 siblings",
                )
                self.assertFalse(handle.is_truncated)

    def test_shellbags_jsonl_reflects_recovered_from_logs_flag(self):
        """Force recovered_from_logs on a public BagMRU hive; JSONL must mirror it.

        No public dirty BagMRU+logs sample exists, so this uses the real open
        path with the recovery flag forced true on the HiveHandle (synthetic).
        """
        hive, sample = _first_public_sample_hive()

        @contextmanager
        def _recovered_open(_path):
            with open_hive_with_recovery(hive) as (raw_hive, trunc, _recovered):
                yield HiveHandle(
                    raw_hive,
                    is_truncated=bool(trunc),
                    recovered_from_logs=True,
                )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            tempfile.NamedTemporaryFile(suffix=".dat") as tmp_hive,
            patch.object(shellbags_mod, "open_hive", _recovered_open),
            patch.object(shellbags_mod.sys, "argv", ["shellbags.py", tmp_hive.name, "-o", "jsonl"]),
            patch("sys.stdout", stdout),
            patch("sys.stderr", stderr),
        ):
            code = shellbags_mod.main()

        self.assertEqual(code, 0, stderr.getvalue())
        records = []
        for line in stdout.getvalue().splitlines():
            if not line.strip():
                continue
            records.append(json.loads(line))
        self.assertGreater(len(records), 0, sample["id"])
        for record in records:
            self.assertTrue(
                record.get("recovered_from_logs"),
                f"expected recovered_from_logs on JSONL for {sample['id']}",
            )
            self.assertTrue((record.get("unmapped") or {}).get("recovered_from_logs"))

    def test_deleted_shellbags_emission_cap_warns_once(self):
        """SHELLBAGS_MAX_DELETED_ENTRIES caps remnant/scanner rows with one warning."""
        samples = {s["id"]: s for s in list_samples()}
        sample = samples.get("ez-usrclass-deleted-bags")
        if sample is None:
            self.skipTest("ez-usrclass-deleted-bags not in manifest")
        try:
            hive = ensure_sample(sample)
        except SampleFetchError as exc:
            message = f"public sample unavailable: {exc}"
            if _in_ci():
                self.fail(message)
            self.skipTest(message)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, {"SHELLBAGS_MAX_DELETED_ENTRIES": "1"}),
            patch.object(
                shellbags_mod.sys,
                "argv",
                ["shellbags.py", str(hive), "-o", "jsonl"],
            ),
            patch("sys.stdout", stdout),
            patch("sys.stderr", stderr),
        ):
            code = shellbags_mod.main()

        self.assertEqual(code, 0, stderr.getvalue())
        records = [json.loads(ln) for ln in stdout.getvalue().splitlines() if ln.strip()]
        deleted = [r for r in records if r.get("is_deleted")]
        self.assertEqual(len(deleted), 1)
        warnings = [ln for ln in stderr.getvalue().splitlines() if "capped" in ln.lower()]
        self.assertEqual(len(warnings), 1, stderr.getvalue())

    def test_discover_transaction_logs_only_beside_ntuser_layout(self):
        """Discovery-only: NTUSER.DAT + .LOG1 sibling names are found (not a full open).

        Placeholder bytes — does not open a hive or run ShellBags. Documents that
        the upload/staging layout keeps logs next to user hives for discover_*.
        """
        with tempfile.TemporaryDirectory(prefix="shellbags-ntuser-logs-") as tmp:
            user_dir = Path(tmp) / "Content" / "C" / "Users" / "alice"
            user_dir.mkdir(parents=True)
            hive = user_dir / "NTUSER.DAT"
            log1 = user_dir / "NTUSER.DAT.LOG1"
            # Minimal placeholder bytes; discover_transaction_logs only needs names.
            hive.write_bytes(b"regf" + b"\x00" * 32)
            log1.write_bytes(b"HvLE" + b"\x00" * 16)

            found = discover_transaction_logs(hive)
            self.assertIsNotNone(found.log1_path)
            self.assertTrue(found.log1_path.endswith("NTUSER.DAT.LOG1"))
            self.assertTrue(Path(found.log1_path).is_file())


def _ensure_museum_win11_amcache_dirty() -> tuple[Path, Path, Path]:
    """Fetch public dirty Amcache + logs (MIT, DFIR Artifact Museum) into cache."""
    cache = Path(__file__).resolve().parent / "parsers" / "amcache" / "testdata" / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    samples = (
        (
            "museum-win11-Amcache.hve",
            "https://raw.githubusercontent.com/AndrewRathbun/DFIRArtifactMuseum/"
            "b26e860e0168a47870da9ce8e7681b87691c7ab7/Windows/Amcache/Win11/"
            "RathbunVM/Amcache.hve",
            "87c40807d612640a818662904db5f558c215e03f83d6f050c2a5c4449ac8fede",
        ),
        (
            "museum-win11-Amcache.hve.LOG1",
            "https://raw.githubusercontent.com/AndrewRathbun/DFIRArtifactMuseum/"
            "b26e860e0168a47870da9ce8e7681b87691c7ab7/Windows/Amcache/Win11/"
            "RathbunVM/Amcache.hve.LOG1",
            "bffb5f40ef937a7c44245fb3a170eb7b5eb284111391f245c570fd209211df7f",
        ),
        (
            "museum-win11-Amcache.hve.LOG2",
            "https://raw.githubusercontent.com/AndrewRathbun/DFIRArtifactMuseum/"
            "b26e860e0168a47870da9ce8e7681b87691c7ab7/Windows/Amcache/Win11/"
            "RathbunVM/Amcache.hve.LOG2",
            "2cb3494f0a4d51e955d5701e83333f6d4994e8d1d429e2780b5d86dab111ae92",
        ),
    )
    paths: list[Path] = []
    for name, url, sha256 in samples:
        dest = cache / name
        if not dest.is_file():
            try:
                with urllib.request.urlopen(url, timeout=60) as resp:
                    dest.write_bytes(resp.read())
            except Exception as exc:  # noqa: BLE001 — network / offline
                message = f"public dirty Amcache sample {name} unavailable: {exc}"
                if _in_ci():
                    raise AssertionError(message) from exc
                raise unittest.SkipTest(message) from exc
        digest = hashlib.sha256(dest.read_bytes()).hexdigest()
        if digest != sha256:
            raise AssertionError(f"hash mismatch for {name}: got {digest}, expected {sha256}")
        paths.append(dest)
    return paths[0], paths[1], paths[2]
