# Hayabusa stays EVTX; Artifact-family category is incompatible with Classic

Hayabusa and other ZIP/repo-imported Sigma stay Classic Lucene on EVTX. We do not map SigmaHQ event-type categories such as `file_event` onto MFT or any other Artifact family. Classic autorun already excludes the in-app platform pack; it MUST also treat a non-evtx Artifact-index `category` (`mft`, `usnjrnl`, …) as incompatible so a stray `product: windows` + `category: mft` rule is not queried as EVTX. Platform-pack Detections continue to compile with ES|QL and `engine=esql` Findings.

We rejected guessing a non-EVTX family from generic SigmaHQ categories, leaving Classic product-only (which would search EVTX for `category: mft`), and running imported non-platform rules through the ES|QL pack path.
