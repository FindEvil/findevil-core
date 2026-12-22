"""ShimCache (AppCompatCache) decoder and RegistryParser wiring."""

from .decoder import (
    ShimCacheCounters,
    ShimCacheEntry,
    ShimCacheResult,
    decode_appcompat_cache,
)
from .extract import (
    ShimCacheWireCounters,
    decode_shimcache,
    entry_to_document,
    iter_shimcache_docs,
)
from .hive import (
    AppCompatCacheValue,
    FakeSystemHive,
    YarpSystemHiveAdapter,
    adapt_system_hive,
    fetch_appcompat_cache_values,
)
from .indexing import (
    SHIMCACHE_INDEX,
    get_shimcache_index_mapping,
    shimcache_document_id,
)

__all__ = [
    "SHIMCACHE_INDEX",
    "AppCompatCacheValue",
    "FakeSystemHive",
    "ShimCacheCounters",
    "ShimCacheEntry",
    "ShimCacheResult",
    "ShimCacheWireCounters",
    "YarpSystemHiveAdapter",
    "adapt_system_hive",
    "decode_appcompat_cache",
    "decode_shimcache",
    "entry_to_document",
    "fetch_appcompat_cache_values",
    "get_shimcache_index_mapping",
    "iter_shimcache_docs",
    "shimcache_document_id",
]
