# Routing golden samples

Tiny **synthetic** header-only files used by routing confidence tests.

- Not real evidence, not copyrighted dumps, not client data.
- Most files are about 64 bytes of magic/header padding so signature detection can run without a full artifact.
- `raw_mbr.bin` is a 512-byte synthetic MBR (ends in `55 AA`) for raw disk-image routing; pair it with a `.dd` / `.raw` / `.img` / `.001` basename in tests.
- Disk-image goldens (`ewf_evf.bin`, `vhd_conectix.bin`, `vhdx_vhdxfile.bin`, `vmdk_*.bin`, `raw_mbr.bin`) detect a type but have **no ingest parser yet** (`chosen_parser` is `None` until a later #503 ticket).
- Veeam goldens (`vbk_format9.bin`, `vbk_format13.bin`) are synthetic 304-byte `StorageHeader` blobs only (#523); no parser until ingest wiring.
- Partition-detection goldens for #510 (headers only): `bitlocker_fve.bin` (OEM `-FVE-FS-`) and `corrupt_gpt.bin` (protective MBR + bad GPT signature). Used by `processor.disk_images.test_partitions`, not the routing confidence table.
- `mpenginedb_plain.bin` is a copy of the SQLite header. Renamed to `mpenginedb.db` it routes to `mpenginedb2es`. An encrypted database has no SQLite header and routes by that same file name.
- Expected parser routing lives in `processor/test_routing_confidence.py`.
