# Activities cache splits OCSF class by kind

**Activities cache** is one searchable family, but kinds are different investigator questions. App engagement, clipboard, and other map to Process Activity (`class_uid` 1007, Launch). Content opened maps to File System Activity (`class_uid` 1001, Read). That matches how Browser activity splits HTTP vs file classes, so search and detections can filter by class without splitting Elasticsearch indexes. Changing these classes later would rewrite the `activities_cache` index.

**Considered options:** every row as Process Activity 1007; thin OCSF envelope with forensic fields only in `unmapped`.
