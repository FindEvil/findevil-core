"""ShellBags parser survives truncated / corrupt hives."""

from __future__ import annotations

import unittest

from processor.parsers.registry.hive_reader import HiveCellError
from processor.parsers.shellitems.shellbags.shellbags import get_shellbags


class _TruncatedHive:
    """Stand-in hive whose BagMRU open fails like a truncated YARP hive."""

    is_truncated = True

    def open(self, path):
        raise HiveCellError("truncated hive does not support key path lookup")


class ShellBagsTruncatedHiveTests(unittest.TestCase):
    def test_get_shellbags_returns_empty_on_truncated_cell(self):
        bags = list(get_shellbags(_TruncatedHive()))
        self.assertEqual(bags, [])
