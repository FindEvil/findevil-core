# Public `$MFT` + `$UsnJrnl:$J` pair

Same-volume pair for issue #552 / parent issue #368.

| File | Role | Size | SHA-256 |
| --- | --- | ---: | --- |
| `MFT` | `$MFT` | 594944 | `f0e29fb287cd41ae832bfcafdb180a2393ee74d118236f4cdd57657d9b07d385` |
| `UsnJrnl_J` | `$UsnJrnl:$J` | 10992 | `877a74a10c2bedcd1a89fb27730f3594a1cfc98d8151180cbd81655e81e6e780` |

**Source volume:** [zeroscience/Kokino](https://github.com/zeroscience/Kokino) `tests/fixtures/testfs1-win` @ `f3a9c8afa7c2edd586dca288c94373861168e8a1`  
**Volume SHA-256:** `e10540e4373f95b665b7e9ee56a22e38628bf6f6a964806450ee690873b746b1`  
**License:** Apache-2.0 (Kokino). Base `testfs1` is MIT OR Apache-2.0 (Colin Finck `ntfs` crate testdata). Invented LAB fixture data only — not engagement evidence.

**Extraction (reproducible):**

```bash
curl -fsSL -o testfs1-win \
  "https://raw.githubusercontent.com/zeroscience/Kokino/f3a9c8afa7c2edd586dca288c94373861168e8a1/tests/fixtures/testfs1-win"
sha256sum testfs1-win  # must match volume hash above
icat testfs1-win 0 > MFT
icat testfs1-win 138-128-4 > UsnJrnl_J
```

See `manifest.json` for the machine-readable pin. Decision note: [`docs/parsers/usn-full-path-decision.md`](../../../../../../docs/parsers/usn-full-path-decision.md).
