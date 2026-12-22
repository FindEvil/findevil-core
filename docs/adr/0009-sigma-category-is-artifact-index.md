# Sigma category is the Artifact index; other Windows categories stay EVTX

In-app Sigma Detections identify the Artifact family as logsource `product: windows` plus `category: <canonical index>` (for example `category: mft` → FROM mft). We overrode SigmaHQ’s event-type `category` (`file_event`, `ps_script`) so Sysmon file events and MFT are not the same Log source even though both are OCSF class 1001. Compile still maps `product: windows` with no Artifact-index category — including empty category and SigmaHQ types — to FROM evtx, so the Detection editor’s EVTX dialect from the first editor ship stays valid. `file_event` never means MFT.

We rejected `service:` (Windows channel in SigmaHQ), a custom `artifact:` key, a separate `product: findeveil`, and requiring `category: evtx` on every EVTX rule.

All current Artifact families use `product: windows`. Linux/macOS artifacts are a later follow-on with a different product; an unknown product fails compile.


YAML `category` and the editor dropdown id are the canonical index (`useraccesslogging`, `evtx`, `powershell`). Compile also accepts existing Search aliases (`ual`, `eventlog`) and maps them to that index. Dropdown labels MUST disambiguate families whose index name sounds like EVTX (`powershell` is Console History, `defender` is MPLog, `registry` is hive parser). SigmaHQ `ps_script` / `file_event` still compile to EVTX.

