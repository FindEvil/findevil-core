# Synthetic MpEngineDb fixtures

Hand-crafted or generator-produced regression inputs for the MpEngineDb **container** (decrypt + WAL).

Rules:

- No real `mpenginedb.db` evidence, triage packages, or client identifiers.
- No mpdbx or Plaso-PR fixtures.
- Prefer regenerating with `processor.parsers.defender.mpenginedb.synthetic` at test time.
- Placeholders only (`contoso`, `WS-01`, `alice`).

Golden binaries in this folder (if any) must document how they were produced in a short comment here when added.
