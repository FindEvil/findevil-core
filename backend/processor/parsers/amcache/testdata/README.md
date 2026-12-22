# Amcache real-hive test samples

Public Amcache.hve fixtures for ticket 2 (#394). **No client or engagement data.**

## Committed sample (always present)

| File | Source | Commit | License | SHA-256 |
| --- | --- | --- | --- | --- |
| `win10-Amcache.hve` | [plaso `test_data/winreg/win10-Amcache.hve`](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/test_data/winreg/win10-Amcache.hve) | `34d63daad1beee52006f93de75ff17934700e3af` | Apache-2.0 | `4e574ac939d423947701302bc35d9a0da0b669a5fb86dbf8157a46c6f38f2c6d` |

This 512 KiB hive is committed so one real-hive test always runs offline (A4). See also `THIRD_PARTY_NOTICES.md` at the repo root.

## Fetched samples (gitignored cache)

Other samples are listed in `manifest.json` and downloaded by
`../scripts/fetch_samples.py` into `cache/` (gitignored), pinned by SHA-256.

| Id | Source | Commit | License |
| --- | --- | --- | --- |
| `plaso-Amcache.hve` | plaso `test_data/winreg/Amcache.hve` | `34d63da…` | Apache-2.0 |
| `museum-win2012r2-Amcache.hve` (+ LOG1/LOG2) | [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum) `Windows/Amcache/Win2012R2/StolenSzechuan/` | `b26e860e0168a47870da9ce8e7681b87691c7ab7` | MIT |
| `museum-win11-Amcache.hve` (+ LOG1/LOG2) | same museum `Windows/Amcache/Win11/RathbunVM/` | `b26e860…` | MIT |

```bash
python backend/processor/parsers/amcache/scripts/fetch_samples.py
```

Expected entry counts (A1, independent of the decoder) for the three clean/primary
samples are constants in the real-hive tests. Win11 dirty counts with and without
logs are recorded in the PR that lands ticket 2.
