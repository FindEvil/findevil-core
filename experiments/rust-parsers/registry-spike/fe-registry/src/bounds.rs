//! Hard caps for untrusted on-disk counts and allocations.

/// Max value-list offsets we will materialize from one key.
pub const MAX_VALUE_LIST: usize = 100_000;

/// Max db segment list entries we will walk.
pub const MAX_DB_SEGMENTS: usize = 65_536;

/// Max resolved subkey offsets across a list walk.
pub const MAX_SUBKEYS: usize = 100_000;

/// Max list-resolution steps (ri expansion + visits).
pub const MAX_LIST_STEPS: usize = 100_000;

/// Hard cap on hive buffer growth during HvLE dirty-page replay (bytes).
/// Hostile logs with huge `hive_bins_data_size` / page offsets must soft-fail,
/// not allocate multi-GiB buffers.
pub const MAX_HIVE_BYTES: usize = 256 * 1024 * 1024;

/// Clamp an on-disk count by how many fixed-size entries fit in `avail_bytes`
/// and by a hard maximum. Marks `truncated` when the declared count exceeds either.
pub fn clamp_count(
    declared: usize,
    avail_bytes: usize,
    entry_size: usize,
    hard_max: usize,
    truncated: &mut bool,
) -> usize {
    if entry_size == 0 {
        *truncated = true;
        return 0;
    }
    let from_bytes = avail_bytes / entry_size;
    let capped = declared.min(from_bytes).min(hard_max);
    if declared > capped {
        *truncated = true;
    }
    capped
}
