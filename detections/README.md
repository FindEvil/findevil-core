# Detections as Code

Sigma YAML rules for the Detection platform live under this directory.

See [docs/detections-as-code.md](../docs/detections-as-code.md) for the full workflow.

```bash
# Sync core pack into the Detection library
cd backend && DJANGO_USE_SQLITE_TESTS=1 PYTHONPATH=. python manage.py sync_detection_pack \
    --path ../detections/sigma/core

# Validate a single rule
python manage.py validate_detection_rule ../detections/sigma/core/powershell/example_ps_script.yml
```

## Hayabusa (Yamato Security)

Clone the vendor pack (gitignored under `detections/vendor/`):

```bash
git clone --depth 1 --filter=blob:none --sparse \
  https://github.com/Yamato-Security/hayabusa-rules.git \
  detections/vendor/hayabusa-rules
cd detections/vendor/hayabusa-rules && git sparse-checkout set sigma
```

Sync **builtin** Windows-channel rules (recommended for EVTX without Sysmon):

```bash
cd backend && PYTHONPATH=. python manage.py sync_detection_pack \
  --path ../detections/vendor/hayabusa-rules/sigma/builtin \
  --source-repo hayabusa \
  --exclude-dir unsupported \
  --exclude-dir deprecated \
  --exclude-dir placeholder \
  --group Hayabusa \
  --organization-id <org_id>
```

Sync **Sysmon** rules when Sysmon Operational EVTX is ingested:

```bash
cd backend && PYTHONPATH=. python manage.py sync_detection_pack \
  --path ../detections/vendor/hayabusa-rules/sigma/sysmon \
  --source-repo hayabusa \
  --exclude-dir unsupported \
  --exclude-dir deprecated \
  --exclude-dir placeholder \
  --group "Hayabusa Sysmon" \
  --organization-id <org_id>
```

Hayabusa rules de-abstract `Channel` / `EventID` for Security 4688, PowerShell, etc.
Our EVTX pipeline maps those fields to `unmapped.channel` / `metadata.event_code` and
indexes EventData under flattened `event_data` (mapping v2.2) so rules can match after reparse.
