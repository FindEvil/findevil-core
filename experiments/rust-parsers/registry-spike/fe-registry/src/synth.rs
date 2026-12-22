//! Tiny synthetic REGF hive builder for unit tests (public sample shapes only).
//!
//! Layout helpers encode Metz REGF cells; hashes in lf/lh entries are placeholders.

#![cfg(test)]

use crate::header::{xor32_checksum, BASE_BLOCK_SIZE};
use crate::util::align8;
use std::collections::HashMap;

const NONE: u32 = 0xffff_ffff;

/// In-progress hive: cells are appended into a single hbin padded to 4096 bytes.
pub struct HiveBuilder {
    cells: Vec<u8>,
    labels: HashMap<&'static str, u32>,
}

impl HiveBuilder {
    pub fn new() -> Self {
        // Offset 0..32 is reserved for the hbin header so cell offsets match
        // hive-bin-relative pointers used in the finished file.
        Self {
            cells: vec![0u8; 32],
            labels: HashMap::new(),
        }
    }

    fn push_cell(&mut self, payload: &[u8]) -> u32 {
        self.push_cell_sized(payload, true)
    }

    /// Append a cell; `allocated=false` writes a positive size (unallocated / free).
    fn push_cell_sized(&mut self, payload: &[u8], allocated: bool) -> u32 {
        let offset = self.cells.len() as u32;
        let total = align8(4 + payload.len());
        let mut cell = vec![0u8; total];
        let size = if allocated {
            -(total as i32)
        } else {
            total as i32
        };
        cell[0..4].copy_from_slice(&size.to_le_bytes());
        cell[4..4 + payload.len()].copy_from_slice(payload);
        self.cells.extend_from_slice(&cell);
        offset
    }

    /// Free (unallocated) cell holding raw remnant bytes (carved for nk/vk).
    pub fn add_free_remnant(&mut self, label: &'static str, remnant: &[u8]) -> u32 {
        let off = self.push_cell_sized(remnant, false);
        self.label(label, off);
        off
    }

    /// Allocated cell with extra trailing slack bytes after a valid vk payload.
    pub fn add_vk_with_slack(
        &mut self,
        label: &'static str,
        name: &str,
        data_type: u32,
        data: &[u8],
        slack_remnant: &[u8],
    ) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"vk");
        let name_bytes = name.as_bytes();
        payload.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        let (size_raw, data_off) = if data.len() <= 4 {
            let mut buf = [0u8; 4];
            buf[..data.len()].copy_from_slice(data);
            (data.len() as u32 | 0x8000_0000, u32::from_le_bytes(buf))
        } else {
            panic!("resident data only for slack helper");
        };
        payload.extend_from_slice(&size_raw.to_le_bytes());
        payload.extend_from_slice(&data_off.to_le_bytes());
        payload.extend_from_slice(&data_type.to_le_bytes());
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(name_bytes);
        // Alignment padding + explicit slack remnant (another vk signature).
        let logical = payload.len();
        let padded = align8(logical);
        payload.resize(padded, 0);
        payload.extend_from_slice(slack_remnant);
        let off = self.push_cell_sized(&payload, true);
        self.label(label, off);
        off
    }

    pub fn label(&mut self, name: &'static str, offset: u32) {
        self.labels.insert(name, offset);
    }

    pub fn get(&self, name: &'static str) -> u32 {
        *self.labels.get(name).expect("missing label")
    }

    /// Minimal SK with empty descriptor.
    pub fn add_sk(&mut self, label: &'static str) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"sk");
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&NONE.to_le_bytes());
        payload.extend_from_slice(&NONE.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    /// Named key with ASCII name (`KEY_COMP_NAME`).
    pub fn add_nk(
        &mut self,
        label: &'static str,
        name: &str,
        flags: u16,
        last_write: u64,
        parent: u32,
        subkey_count: u32,
        subkey_list: u32,
        value_count: u32,
        value_list: u32,
        sk: u32,
    ) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"nk");
        payload.extend_from_slice(&(flags | 0x0020).to_le_bytes());
        payload.extend_from_slice(&last_write.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&parent.to_le_bytes());
        payload.extend_from_slice(&subkey_count.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&subkey_list.to_le_bytes());
        payload.extend_from_slice(&NONE.to_le_bytes());
        payload.extend_from_slice(&value_count.to_le_bytes());
        payload.extend_from_slice(&value_list.to_le_bytes());
        payload.extend_from_slice(&sk.to_le_bytes());
        payload.extend_from_slice(&NONE.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        let name_bytes = name.as_bytes();
        payload.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(name_bytes);
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    pub fn add_vk(
        &mut self,
        label: &'static str,
        name: &str,
        data_type: u32,
        data: &[u8],
        data_cell_offset: Option<u32>,
    ) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"vk");
        let name_bytes = name.as_bytes();
        payload.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        let (size_raw, data_off) = if let Some(off) = data_cell_offset {
            (data.len() as u32, off)
        } else if data.len() <= 4 {
            let mut buf = [0u8; 4];
            buf[..data.len()].copy_from_slice(data);
            (data.len() as u32 | 0x8000_0000, u32::from_le_bytes(buf))
        } else {
            panic!("non-resident data needs data_cell_offset");
        };
        payload.extend_from_slice(&size_raw.to_le_bytes());
        payload.extend_from_slice(&data_off.to_le_bytes());
        payload.extend_from_slice(&data_type.to_le_bytes());
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(name_bytes);
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    pub fn add_data_cell(&mut self, label: &'static str, data: &[u8]) -> u32 {
        let off = self.push_cell(data);
        self.label(label, off);
        off
    }

    pub fn add_value_list(&mut self, label: &'static str, vk_offsets: &[u32]) -> u32 {
        let mut payload = Vec::new();
        for off in vk_offsets {
            payload.extend_from_slice(&off.to_le_bytes());
        }
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    pub fn add_lf(&mut self, label: &'static str, entries: &[(u32, [u8; 4])]) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"lf");
        payload.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (nk, hash) in entries {
            payload.extend_from_slice(&nk.to_le_bytes());
            payload.extend_from_slice(hash);
        }
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    pub fn add_lh(&mut self, label: &'static str, entries: &[(u32, u32)]) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"lh");
        payload.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (nk, hash) in entries {
            payload.extend_from_slice(&nk.to_le_bytes());
            payload.extend_from_slice(&hash.to_le_bytes());
        }
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    pub fn add_li(&mut self, label: &'static str, nks: &[u32]) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"li");
        payload.extend_from_slice(&(nks.len() as u16).to_le_bytes());
        for nk in nks {
            payload.extend_from_slice(&nk.to_le_bytes());
        }
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    pub fn add_ri(&mut self, label: &'static str, lists: &[u32]) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"ri");
        payload.extend_from_slice(&(lists.len() as u16).to_le_bytes());
        for l in lists {
            payload.extend_from_slice(&l.to_le_bytes());
        }
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    pub fn add_db(&mut self, label: &'static str, segment_count: u16, list_offset: u32) -> u32 {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"db");
        payload.extend_from_slice(&segment_count.to_le_bytes());
        payload.extend_from_slice(&list_offset.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    pub fn add_offset_list(&mut self, label: &'static str, offsets: &[u32]) -> u32 {
        let mut payload = Vec::new();
        for o in offsets {
            payload.extend_from_slice(&o.to_le_bytes());
        }
        let off = self.push_cell(&payload);
        self.label(label, off);
        off
    }

    /// Finish into a complete hive file with hbin(s) padded to 4096-byte multiples.
    pub fn finish(self, root_label: &'static str) -> Vec<u8> {
        let root = self.get(root_label);
        let cell_bytes = self.cells;
        let hbin_size = ((cell_bytes.len().max(4096) + 4095) / 4096) * 4096;

        let mut hbin = vec![0u8; hbin_size];
        // cell_bytes already starts with 32 bytes of header padding.
        hbin[..cell_bytes.len()].copy_from_slice(&cell_bytes);
        hbin[0..4].copy_from_slice(b"hbin");
        hbin[4..8].copy_from_slice(&0u32.to_le_bytes());
        hbin[8..12].copy_from_slice(&(hbin_size as u32).to_le_bytes());

        let mut header = vec![0u8; BASE_BLOCK_SIZE];
        header[0..4].copy_from_slice(b"regf");
        header[4..8].copy_from_slice(&1u32.to_le_bytes());
        header[8..12].copy_from_slice(&1u32.to_le_bytes());
        header[12..20].copy_from_slice(&132_000_000_000_000_000u64.to_le_bytes());
        header[20..24].copy_from_slice(&1u32.to_le_bytes());
        header[24..28].copy_from_slice(&3u32.to_le_bytes());
        header[28..32].copy_from_slice(&0u32.to_le_bytes());
        header[32..36].copy_from_slice(&1u32.to_le_bytes());
        header[36..40].copy_from_slice(&root.to_le_bytes());
        header[40..44].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        header[44..48].copy_from_slice(&1u32.to_le_bytes());
        let csum = xor32_checksum(&header[..508]);
        header[508..512].copy_from_slice(&csum.to_le_bytes());

        let mut out = header;
        out.extend_from_slice(&hbin);
        out
    }
}

/// Root with one child via `lf`, one DWORD value, one SK.
pub fn hive_with_lf() -> Vec<u8> {
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    let child = b.add_nk("child", "Child", 0, 132_000_000_000_000_001, 0, 0, NONE, 0, NONE, sk);
    let vk = b.add_vk("vk", "Answer", 4, &42u32.to_le_bytes(), None);
    let vlist = b.add_value_list("vlist", &[vk]);
    let lf = b.add_lf("lf", &[(child, *b"Chil")]);
    b.add_nk(
        "root",
        "ROOT",
        0x0004,
        132_000_000_000_000_000,
        NONE,
        1,
        lf,
        1,
        vlist,
        sk,
    );
    b.finish("root")
}

pub fn hive_with_lh() -> Vec<u8> {
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    let vk = b.add_vk("vk", "FromLh", 4, &7u32.to_le_bytes(), None);
    let vlist = b.add_value_list("vlist", &[vk]);
    let child = b.add_nk("child", "Leaf", 0, 1, 0, 0, NONE, 1, vlist, sk);
    let lh = b.add_lh("lh", &[(child, 0x1234_5678)]);
    b.add_nk("root", "ROOT", 0x0004, 1, NONE, 1, lh, 0, NONE, sk);
    b.finish("root")
}

pub fn hive_with_li() -> Vec<u8> {
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    let vk = b.add_vk("vk", "FromLi", 4, &8u32.to_le_bytes(), None);
    let vlist = b.add_value_list("vlist", &[vk]);
    let child = b.add_nk("child", "Item", 0, 1, 0, 0, NONE, 1, vlist, sk);
    let li = b.add_li("li", &[child]);
    b.add_nk("root", "ROOT", 0x0004, 1, NONE, 1, li, 0, NONE, sk);
    b.finish("root")
}

pub fn hive_with_ri() -> Vec<u8> {
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    let vk = b.add_vk("vk", "FromRi", 4, &9u32.to_le_bytes(), None);
    let vlist = b.add_value_list("vlist", &[vk]);
    let child = b.add_nk("child", "Deep", 0, 1, 0, 0, NONE, 1, vlist, sk);
    let li = b.add_li("li", &[child]);
    let ri = b.add_ri("ri", &[li]);
    b.add_nk("root", "ROOT", 0x0004, 1, NONE, 1, ri, 0, NONE, sk);
    b.finish("root")
}

/// Big-data value split across two segments via `db`.
pub fn hive_with_big_data() -> (Vec<u8>, Vec<u8>) {
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    let part1: Vec<u8> = (0u8..100).collect();
    let part2: Vec<u8> = (100u8..180).collect();
    let expected: Vec<u8> = part1.iter().chain(part2.iter()).copied().collect();
    let s1 = b.add_data_cell("s1", &part1);
    let s2 = b.add_data_cell("s2", &part2);
    let seg_list = b.add_offset_list("segs", &[s1, s2]);
    let db = b.add_db("db", 2, seg_list);
    let vk = b.add_vk("vk", "Blob", 3, &expected, Some(db));
    let vlist = b.add_value_list("vlist", &[vk]);
    b.add_nk("root", "ROOT", 0x0004, 1, NONE, 0, NONE, 1, vlist, sk);
    (b.finish("root"), expected)
}

/// Build a minimal `nk` payload (ASCII name) for embedding in free/slack space.
fn nk_payload(name: &str, flags: u16, last_write: u64, parent: u32, value_count: u32, value_list: u32, sk: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"nk");
    payload.extend_from_slice(&(flags | 0x0020).to_le_bytes());
    payload.extend_from_slice(&last_write.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&parent.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&NONE.to_le_bytes());
    payload.extend_from_slice(&NONE.to_le_bytes());
    payload.extend_from_slice(&value_count.to_le_bytes());
    payload.extend_from_slice(&value_list.to_le_bytes());
    payload.extend_from_slice(&sk.to_le_bytes());
    payload.extend_from_slice(&NONE.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    let name_bytes = name.as_bytes();
    payload.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(name_bytes);
    payload
}

fn vk_payload(name: &str, data_type: u32, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"vk");
    let name_bytes = name.as_bytes();
    payload.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    let mut buf = [0u8; 4];
    let n = data.len().min(4);
    buf[..n].copy_from_slice(&data[..n]);
    let size_raw = (n as u32) | 0x8000_0000;
    payload.extend_from_slice(&size_raw.to_le_bytes());
    payload.extend_from_slice(&u32::from_le_bytes(buf).to_le_bytes());
    payload.extend_from_slice(&data_type.to_le_bytes());
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(name_bytes);
    payload
}

/// Live root + a free cell containing a deleted named key (unallocated recovery).
pub fn hive_with_deleted_unallocated() -> Vec<u8> {
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    let live_vk = b.add_vk("live_vk", "Alive", 4, &1u32.to_le_bytes(), None);
    let live_list = b.add_value_list("live_list", &[live_vk]);
    // Remnant: deleted key "Gone" with one resident DWORD value embedded after a
    // free-list next pointer (0xFFFFFFFF), simulating coalesced free space.
    let mut remnant = Vec::new();
    remnant.extend_from_slice(&NONE.to_le_bytes()); // free-list next
    remnant.extend_from_slice(&nk_payload("Gone", 0, 132_000_000_000_000_002, 0, 0, NONE, sk));
    // Also embed a deleted value remnant for carving.
    remnant.extend_from_slice(&vk_payload("Secret", 4, &99u32.to_le_bytes()));
    b.add_free_remnant("free", &remnant);
    b.add_nk(
        "root",
        "ROOT",
        0x0004,
        132_000_000_000_000_000,
        NONE,
        0,
        NONE,
        1,
        live_list,
        sk,
    );
    b.finish("root")
}

/// Live value whose allocated cell padding holds a slack `vk` remnant.
pub fn hive_with_slack_remnant() -> Vec<u8> {
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    let slack_vk = vk_payload("SlackVal", 4, &77u32.to_le_bytes());
    let vk = b.add_vk_with_slack("vk", "Live", 4, &5u32.to_le_bytes(), &slack_vk);
    let vlist = b.add_value_list("vlist", &[vk]);
    b.add_nk("root", "ROOT", 0x0004, 1, NONE, 0, NONE, 1, vlist, sk);
    b.finish("root")
}

/// Mark a finished hive dirty by bumping the primary sequence number.
pub fn mark_hive_dirty(hive: &mut [u8]) {
    if hive.len() < 512 {
        return;
    }
    let primary = u32::from_le_bytes(hive[4..8].try_into().unwrap());
    let new_primary = primary.wrapping_add(1);
    hive[4..8].copy_from_slice(&new_primary.to_le_bytes());
    // Leave secondary unchanged → dirty. Fix checksum so recovery uses the
    // "valid checksum but dirty" path.
    let csum = xor32_checksum(&hive[..508]);
    hive[508..512].copy_from_slice(&csum.to_le_bytes());
}

/// Dirty hive + minimal HvLE `.LOG1` that patches the first hive-bin page so the
/// live DWORD value changes from `before` to `after`.
pub fn hive_with_minimal_hvle_log() -> (Vec<u8>, Vec<u8>, u32, u32) {
    use crate::marvin::hvle_marvin32;

    let before = 11u32;
    let after = 42u32;
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    let vk = b.add_vk("vk", "Patched", 4, &before.to_le_bytes(), None);
    let vlist = b.add_value_list("vlist", &[vk]);
    b.add_nk("root", "ROOT", 0x0004, 1, NONE, 0, NONE, 1, vlist, sk);
    let mut hive = b.finish("root");
    mark_hive_dirty(&mut hive);

    // Locate the resident DWORD in the hive-bin area (search for before bytes
    // next to the "Patched" value name context — use the known vk offset).
    let vk_off = {
        // Re-parse labels from a second builder would be cleaner; scan for the
        // resident pattern: size_raw with high bit + little-endian before.
        let bins = &hive[BASE_BLOCK_SIZE..];
        let target = before.to_le_bytes();
        let mut found = None;
        let mut i = 0;
        while i + 20 < bins.len() {
            if &bins[i..i + 2] == b"vk" {
                // data_offset field at +8 from vk sig holds resident bytes.
                let data_field = i + 8;
                if data_field + 4 <= bins.len() && bins[data_field..data_field + 4] == target {
                    found = Some(data_field);
                    break;
                }
            }
            i += 1;
        }
        found.expect("vk resident data")
    };

    // Dirty page: first 512 bytes of hive bins (offset 0), with the patched DWORD.
    let mut page = hive[BASE_BLOCK_SIZE..BASE_BLOCK_SIZE + 512].to_vec();
    let page_rel_data = vk_off; // offset within hive bins
    assert!(page_rel_data + 4 <= 512, "synthetic vk must sit in first page");
    page[page_rel_data..page_rel_data + 4].copy_from_slice(&after.to_le_bytes());

    // HvLE entry: one dirty page at hive-bin offset 0, size 512.
    let seq = u32::from_le_bytes(hive[4..8].try_into().unwrap()); // primary (dirty)
    let secondary = u32::from_le_bytes(hive[8..12].try_into().unwrap());
    // First entry sequence should be >= secondary; use secondary (typical).
    let entry_seq = secondary;

    let hive_bins_data_size = u32::from_le_bytes(hive[40..44].try_into().unwrap());
    let dirty_pages_count = 1u32;
    let mut body_after_hdr = Vec::new();
    // Dirty page reference
    body_after_hdr.extend_from_slice(&0u32.to_le_bytes()); // page offset
    body_after_hdr.extend_from_slice(&512u32.to_le_bytes()); // page size
    body_after_hdr.extend_from_slice(&page);

    let mut entry = vec![0u8; 40];
    entry[0..4].copy_from_slice(b"HvLE");
    // size filled later
    entry[8..12].copy_from_slice(&0u32.to_le_bytes()); // flags
    entry[12..16].copy_from_slice(&entry_seq.to_le_bytes());
    entry[16..20].copy_from_slice(&hive_bins_data_size.to_le_bytes());
    entry[20..24].copy_from_slice(&dirty_pages_count.to_le_bytes());
    // hash1/hash2 placeholders
    entry.extend_from_slice(&body_after_hdr);
    let raw_size = entry.len();
    let padded_size = ((raw_size + 511) / 512) * 512;
    entry.resize(padded_size, 0);
    entry[4..8].copy_from_slice(&(padded_size as u32).to_le_bytes());

    let hash1 = hvle_marvin32(&entry[40..padded_size]);
    entry[24..32].copy_from_slice(&hash1);
    let hash2 = hvle_marvin32(&entry[0..32]);
    entry[32..40].copy_from_slice(&hash2);

    // Log file: 512-byte base block (file type 6) + entry.
    let mut log = vec![0u8; 512];
    log[0..4].copy_from_slice(b"regf");
    // Log primary sequence = first entry sequence (published expected number).
    log[4..8].copy_from_slice(&entry_seq.to_le_bytes());
    log[8..12].copy_from_slice(&entry_seq.to_le_bytes());
    log[12..20].copy_from_slice(&hive[12..20]); // last written
    log[20..28].copy_from_slice(&hive[20..28]); // version
    log[28..32].copy_from_slice(&6u32.to_le_bytes()); // file type HvLE log
    log[32..36].copy_from_slice(&1u32.to_le_bytes());
    log[36..40].copy_from_slice(&hive[36..40]); // root
    log[40..44].copy_from_slice(&hive_bins_data_size.to_le_bytes());
    log[44..48].copy_from_slice(&1u32.to_le_bytes());
    let csum = xor32_checksum(&log[..508]);
    log[508..512].copy_from_slice(&csum.to_le_bytes());
    log.extend_from_slice(&entry);

    let _ = seq; // primary dirty seq retained for clarity
    (hive, log, before, after)
}

/// Build one padded HvLE entry with a single dirty page (Marvin hashes filled).
pub fn build_hvle_entry(
    sequence: u32,
    hive_bins_data_size: u32,
    page_rel: u32,
    page: &[u8],
) -> Vec<u8> {
    use crate::marvin::hvle_marvin32;

    let mut body = Vec::new();
    body.extend_from_slice(&page_rel.to_le_bytes());
    body.extend_from_slice(&(page.len() as u32).to_le_bytes());
    body.extend_from_slice(page);

    let mut entry = vec![0u8; 40];
    entry[0..4].copy_from_slice(b"HvLE");
    entry[8..12].copy_from_slice(&0u32.to_le_bytes());
    entry[12..16].copy_from_slice(&sequence.to_le_bytes());
    entry[16..20].copy_from_slice(&hive_bins_data_size.to_le_bytes());
    entry[20..24].copy_from_slice(&1u32.to_le_bytes());
    entry.extend_from_slice(&body);
    let padded = ((entry.len() + 511) / 512) * 512;
    entry.resize(padded, 0);
    entry[4..8].copy_from_slice(&(padded as u32).to_le_bytes());
    let hash1 = hvle_marvin32(&entry[40..padded]);
    entry[24..32].copy_from_slice(&hash1);
    let hash2 = hvle_marvin32(&entry[0..32]);
    entry[32..40].copy_from_slice(&hash2);
    entry
}

fn hvle_log_header(hive: &[u8], primary_seq: u32) -> Vec<u8> {
    let hive_bins_data_size = u32::from_le_bytes(hive[40..44].try_into().unwrap());
    let mut log = vec![0u8; 512];
    log[0..4].copy_from_slice(b"regf");
    log[4..8].copy_from_slice(&primary_seq.to_le_bytes());
    log[8..12].copy_from_slice(&primary_seq.to_le_bytes());
    log[12..20].copy_from_slice(&hive[12..20]);
    log[20..28].copy_from_slice(&hive[20..28]);
    log[28..32].copy_from_slice(&6u32.to_le_bytes());
    log[32..36].copy_from_slice(&1u32.to_le_bytes());
    log[36..40].copy_from_slice(&hive[36..40]);
    log[40..44].copy_from_slice(&hive_bins_data_size.to_le_bytes());
    log[44..48].copy_from_slice(&1u32.to_le_bytes());
    let csum = xor32_checksum(&log[..508]);
    log[508..512].copy_from_slice(&csum.to_le_bytes());
    log
}

/// Dirty hive + log that retains an already-applied entry before the subsequent one.
///
/// Log primary = subsequent sequence; leading entry has sequence-1 and must be skipped.
pub fn hive_with_hvle_leading_applied_entry() -> (Vec<u8>, Vec<u8>, u32) {
    let (hive, _simple_log, _before, after) = hive_with_minimal_hvle_log();
    let secondary = u32::from_le_bytes(hive[8..12].try_into().unwrap());
    let entry_seq = secondary;
    let bins_size = u32::from_le_bytes(hive[40..44].try_into().unwrap());

    // Locate patched field again for the subsequent page.
    let bins = &hive[BASE_BLOCK_SIZE..];
    let mut data_field = None;
    let mut i = 0;
    while i + 20 < bins.len() {
        if &bins[i..i + 2] == b"vk" {
            let df = i + 8;
            if df + 4 <= bins.len() {
                data_field = Some(df);
                break;
            }
        }
        i += 1;
    }
    let data_field = data_field.expect("vk");
    let page_old = hive[BASE_BLOCK_SIZE..BASE_BLOCK_SIZE + 512].to_vec();
    let mut page_new = page_old.clone();
    page_new[data_field..data_field + 4].copy_from_slice(&after.to_le_bytes());

    // Already-applied entry (sequence entry_seq - 1) with the old page contents.
    let old_seq = entry_seq.wrapping_sub(1);
    let old_entry = build_hvle_entry(old_seq, bins_size, 0, &page_old);
    let new_entry = build_hvle_entry(entry_seq, bins_size, 0, &page_new);

    // Log primary points at the first *subsequent* entry.
    let mut log = hvle_log_header(&hive, entry_seq);
    log.extend_from_slice(&old_entry);
    log.extend_from_slice(&new_entry);
    (hive, log, after)
}

/// Minimal dirty hive + old-format (`DIRT`) log bytes (not replayed).
pub fn hive_with_dirt_log() -> (Vec<u8>, Vec<u8>) {
    let mut hive = hive_with_lf();
    mark_hive_dirty(&mut hive);
    let mut log = vec![0u8; 1024];
    log[0..4].copy_from_slice(b"regf");
    log[4..8].copy_from_slice(&1u32.to_le_bytes());
    log[8..12].copy_from_slice(&1u32.to_le_bytes());
    log[28..32].copy_from_slice(&1u32.to_le_bytes()); // old log file type
    let csum = xor32_checksum(&log[..508]);
    log[508..512].copy_from_slice(&csum.to_le_bytes());
    log[512..516].copy_from_slice(b"DIRT");
    (hive, log)
}

/// Live value list that still points at a free (unallocated) vk cell.
pub fn hive_with_live_list_free_vk() -> Vec<u8> {
    let mut b = HiveBuilder::new();
    let sk = b.add_sk("sk");
    // Allocate then flip to free by building as free remnant with vk payload,
    // while still referencing it from the live value list.
    let free_vk_payload = vk_payload("Freed", 4, &55u32.to_le_bytes());
    let free_vk = b.add_free_remnant("free_vk", &free_vk_payload);
    let vlist = b.add_value_list("vlist", &[free_vk]);
    b.add_nk("root", "ROOT", 0x0004, 1, NONE, 0, NONE, 1, vlist, sk);
    b.finish("root")
}
