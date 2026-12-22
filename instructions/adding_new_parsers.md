# Adding New Parsers to FindEvil Analyzer

This guide outlines the steps required to add a new parser to the system.

## 1. Create Parser Directory Structure

Create a new directory for your parser in `backend/processor/parsers/[PARSER_NAME]/`:
```
backend/processor/parsers/
└── [PARSER_NAME]/
    ├── [parser_name].yaml    # Parser configuration
    ├── [parser_name].py      # Main parser implementation
    ├── [parser_name]2es.py   # Elasticsearch uploader
    ├── OCSF_SCHEMA.md        # OCSF field mapping documentation (required)
    └── ocsf_catalog.yaml     # Machine-readable field catalog (required for OCSF parsers)
```

## 2. Create YAML Configuration

Create a YAML file (`[parser_name].yaml`) that defines how files should be identified:

```yaml
name: Your Parser Name
description: Description of what this parser processes
scan_type: REGEX
pattern: \.[extension]$  # File pattern to match
file_type: PARSER_TYPE  # Unique identifier for your parser
parser: parser_name2es  # Name of your ES parser module
parser_params: '{input_file} {output_file}'
```

## 3. Implement Parser

Create your main parser file (`[parser_name].py`) that processes the raw files:

1. Parse the input file
2. Generate structured output (JSON/JSONL recommended)
3. Include relevant metadata
4. Handle errors appropriately
5. Include command-line interface for testing

## 4. Create OCSF Schema Documentation

Every parser **must** include an `OCSF_SCHEMA.md` file in its directory that documents the schema used for ingestion. This file should:

1. **Identify the schema** – OCSF, ECS, or custom
2. **Link to official documentation** – e.g., schema.ocsf.io for OCSF parsers
3. **Document field mappings** – Tables showing:
   - Classification fields (class_uid, type_uid, activity_id, category_uid, etc.)
   - Object mappings (file, actor, device, etc.)
   - Custom/unmapped fields specific to the artifact
4. **Explain enum values** – Document any type_id, activity_id, or similar enum mappings

For OCSF parsers, use the ShellBags parser as a reference: `backend/processor/parsers/shellitems/shellbags/OCSF_SCHEMA.md`

**Validating OCSF output during development:** When developing or migrating parsers to OCSF, validate output against the schema before merging. For UAL (standalone script, no Django):

```bash
cd backend/processor/parsers/UAL
python validate_ual_ocsf.py --live    # Parse a local .mdb when present; otherwise validate the synthetic sample
python validate_ual_ocsf.py --no-api  # Validate sample via pydantic-ocsf (no network)
```

For Prefetch:

```bash
cd backend/processor/parsers/prefetch
python validate_prefetch_ocsf.py --live    # Validate live output from prefetch.py --ocsf (requires test .pf file)
python validate_prefetch_ocsf.py --no-api  # Validate sample via pydantic-ocsf (no network)
```

Or POST sample records to `https://schema.ocsf.io/api/v2/validate`.

## 4b. Create OCSF field catalog (required)

OCSF-emitting parsers MUST ship `ocsf_catalog.yaml` in the parser directory. The backend discovers catalogs under `backend/processor/parsers/` and the GUI field catalog reads from them (not from hardcoded React tables).

1. Copy structure from a sibling parser — e.g. `backend/processor/parsers/logfile/ocsf_catalog.yaml` or `shellitems/lnk_files/ocsf_catalog.yaml`.
2. Set `artifact_type` to the Elasticsearch index name (e.g. `logfile`, `lnk`).
3. List classification fields, object mappings, `unmapped` join keys, and uploader envelope fields per [`spec/spec-design-ocsf-field-catalog.md`](../spec/spec-design-ocsf-field-catalog.md).
4. Add a `validate_*_ocsf.py` script and `samples/sample_*_ocsf.json` with **placeholder-only** identifiers (`contoso`, `WS-01`).
5. Update the catalog in the **same PR** as any OCSF emission change — CI drift gates enforce this.

## 4c. Detection Log source (required for indexed Artifact families)

Shipping Search records without a Detection Log source is incomplete. Platform-pack Sigma identifies the Artifact family as `product: windows` plus `category: <canonical index>` (ADR-0009–0011). In the same PR that adds a new indexed Artifact family, also:

1. Add a Log source row (id = canonical Elasticsearch index, not a Search alias like `ual`), a disambiguating label, and compile mapping in `backend/processor/parsers/detection/sigma_esql.py`.
2. Extend the compile fixture in `backend/processor/test_detection_editor_api.py` so Sigma with `category: <index>` compiles to ES|QL `FROM <index>` and never `from *`.
3. Do **not** generate Log sources from `ocsf_catalog.yaml` (`artifact_type` already drifts from indexes). CI fails when `PRODUCT_ARTIFACT_INDICES` and Log source ids diverge.
4. Detection fields for non-EVTX families are that index’s OCSF paths. Hayabusa/Windows aliases stay EVTX-only.

Existing OCSF catalog / `OCSF_SCHEMA.md` checklist items remain required for OCSF emitters.

## 5. Implement Elasticsearch Uploader

Create the Elasticsearch uploader (`[parser_name]2es.py`):

1. Inherit from BaseParser
2. Define INDEX_NAME
3. Implement get_index_mapping() with your schema
4. Implement prepare_actions() to format data
5. Implement parse() to process files
6. Handle date fields appropriately

Example structure:
```python
from ..base_parser import BaseParser

class YourParser(BaseParser):
    INDEX_NAME = "your_index_name"
    
    def get_index_mapping(self):
        return {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "type": {"type": "keyword"},
                    "case_name": {"type": "keyword"},
                    "system_name": {"type": "keyword"},
                    # Add your specific fields here
                }
            }
        }

    def prepare_actions(self, data, case_name, system_name):
        # Format data for ES bulk upload
        pass

    def parse(self, input_file, output_dir):
        # Process the file
        pass
```

## 6. Register Parser

1. Add your parser to `backend/processor/parsers/__init__.py`:
```python
from .your_parser.parser2es import YourParser

PARSER_MAPPING = {
    # ... existing parsers ...
    'your_parser': YourParser,
}
```

2. Update `backend/processor/tasks.py`:
```python
MODULE_PATHS = {
    # ... existing paths ...
    'your_parser': 'processor.parsers.your_parser.parser2es',
}

PARSER_CLASSES = {
    # ... existing classes ...
    'your_parser': 'YourParser',
}
```

## 7. Add Frontend Support

1. Create formatter in `frontend/findevilanalyzer/lib/formatters/[parser_name].tsx`:
```typescript
import React from 'react';
import { DetailFormatter } from './types';
import { YourIcon } from 'lucide-react';

export const yourFormatter: DetailFormatter = {
  icon: React.createElement(YourIcon, { className: "h-4 w-4" }),
  format: (source) => {
    // Format your data for display
  }
};
```

2. Register formatter in `frontend/findevilanalyzer/lib/formatters/index.ts`:
```typescript
import { yourFormatter } from './[parser_name]';

// Add to existing formatters
formatters.registerArtifact('your_parser', yourFormatter);
```

3. Add to artifacts list in `frontend/findevilanalyzer/lib/artifacts.tsx`:
```typescript
'your_parser': {
  name: 'Your Parser',
  icon: YourIcon,
  color: 'text-color-500'  // Choose from available color classes
}
```

4. Add custom sidebar view (Optional) in `SystemSidebar.tsx`:
```typescript
{recordType === 'your_parser' && (
  <TabsContent value="overview">
    // Your custom sidebar view
  </TabsContent>
)}
```

## 8. Add Sidebar View (Optional)

If needed, add a custom sidebar view in `SystemSidebar.tsx`:
```typescript
{recordType === 'your_parser' && (
  <TabsContent value="overview">
    // Your custom sidebar view
  </TabsContent>
)}
```

## Testing

1. Test parser independently:
```bash
python your_parser.py test_file.ext output.json
```

2. Test Elasticsearch integration:
```bash
python your_parser2es.py test_file.ext
```

3. Test frontend display with sample data

## Best Practices

1. Always handle errors gracefully
2. Include logging for debugging
3. Make timestamps timezone-aware
4. Follow existing naming conventions
5. Document your code
6. Include type hints where possible
7. Test with various input files
8. Consider performance for large files

## Common Issues

1. Ensure all date fields are properly formatted for Elasticsearch
2. Check file permissions when reading/writing
3. Handle missing or malformed data gracefully
4. Consider memory usage for large files
5. Test dark mode compatibility in frontend
6. Verify index mapping before deployment

## Example Implementation

For a real-world example, see the prefetch parser implementation:
- `backend/processor/parsers/prefetch/prefetch.yaml` - Configuration
- `backend/processor/parsers/prefetch/prefetch.py` - Main parser
- `backend/processor/parsers/prefetch/prefetch2es.py` - ES uploader
- `backend/processor/parsers/prefetch/OCSF_SCHEMA.md` - OCSF schema documentation (Prefetch example)
- `frontend/findevilanalyzer/lib/formatters/prefetch.tsx` - Frontend formatter 