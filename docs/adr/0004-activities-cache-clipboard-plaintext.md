# Index Activities cache clipboard plaintext

Clipboard text from **Activities cache** is often secrets, and **Saved login** never indexes passwords. We still index clipboard plaintext into search so analysts can find pasted commands, URLs, and credentials. Access stays Organization-scoped like every other indexed record. Changing this later means re-parsing and dropping fields already stored in Elasticsearch.

**Considered options:** metadata only (time, app, format, size); plaintext in the detail pane but not `search_blob`; skip clipboard rows.
