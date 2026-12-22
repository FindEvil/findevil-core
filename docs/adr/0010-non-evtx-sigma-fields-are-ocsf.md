# Non-EVTX Sigma fields are OCSF paths

Platform-pack Sigma for a non-EVTX Artifact family uses that index’s OCSF field paths (`file.path`, `unmapped.is_ads`). EVTX keeps the existing Hayabusa / Windows field aliases. The OCSF pipeline’s Hayabusa aliases are gated on the resolved compile index being `evtx`, not on `product: windows` alone — otherwise `category: mft` rules would still be rewritten as Event Log fields.

We rejected OCSF-only EVTX authoring (it would reopen the first editor ship), native parser/CSV names as the Detection language, and SigmaHQ Windows names on every Artifact family.

Non-EVTX Log sources do not get field-alias pipelines or a shared mega-map. Authors type the paths already indexed on that Artifact family. EVTX keeps the existing Hayabusa map only.
