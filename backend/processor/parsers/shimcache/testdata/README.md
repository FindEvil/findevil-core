# ShimCache real-hive test samples

Public SYSTEM hive fixtures for ticket 2 (#397). **No client or engagement data.**

## Fetched samples (gitignored cache)

Samples are listed in `manifest.json` and downloaded by
`../scripts/fetch_samples.py` into `cache/` (gitignored), pinned by SHA-256.

| Id | Source | Commit | License |
| --- | --- | --- | --- |
| `dfwinreg-SYSTEM` | [dfwinreg `test_data/SYSTEM`](https://github.com/log2timeline/dfwinreg/blob/53edd69a49989e89ad7389a702259e93c1394bd4/test_data/SYSTEM) | `53edd69a…` | Apache-2.0 |

```bash
python backend/processor/parsers/shimcache/scripts/fetch_samples.py
```

This ~8.3 MiB hive is **not** committed (size). The real-hive integration test
downloads it on demand and re-checks the SHA-256 of any cached file. A hash
mismatch always fails. In CI (`CI` / `GITHUB_ACTIONS`) a fetch or cache failure
also fails. Outside CI, skip only on a real network transport error.
The PR for #397 records independent-tool entry counts for ControlSet001, and
`PublicSystemHiveTests` asserts ControlSet001 = 222.

## Oracle note

Entry counts in the PR were obtained by running a published tool **by hand**
(`shimcache4n6` from SecurityRonin/shimcache-forensic, Apache-2.0) against the
dfwinreg SYSTEM hive. No community parser code was copied into this repo.
