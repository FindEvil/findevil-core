"""Amcache.hve decoder: structured file and program inventory records.

Tickets 1–2 of 3 (#393/#394): pure-Python decoder, hive interface, and
RegistryParser wiring into the ``amcache`` index. Hunt-tool updates are #395.
"""

from .decoder import AmcacheCounters, decode_amcache, iter_amcache
from .hive import FakeHive, HiveAccess, YarpHiveAdapter
from .indexing import AMCACHE_INDEX, amcache_document_id, get_amcache_index_mapping

__all__ = [
    "AMCACHE_INDEX",
    "AmcacheCounters",
    "FakeHive",
    "HiveAccess",
    "YarpHiveAdapter",
    "amcache_document_id",
    "decode_amcache",
    "get_amcache_index_mapping",
    "iter_amcache",
]
