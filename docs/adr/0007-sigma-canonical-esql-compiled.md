# Sigma is the saved Detection; ES|QL is compiled

Find Evil is not a multi-backend SIEM, so we considered authoring Detections as ES|QL only. We kept Sigma YAML as the Detection body in the shared library and compile to ES|QL for Test, Open in ES|QL search, and pack runs. The editor’s ES|QL pane is a live preview and must not be persisted. Dropping Sigma would replace logsource and Sigma 2 correlations with a custom form and make a later second backend more expensive.
