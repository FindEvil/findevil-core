# Recent Documents Parser

Parser for Windows Recent Documents registry entries that contain shell item data.

## Overview

Recent Documents are stored in the Windows registry and contain shell item information for recently accessed files organized by file extension.

## Status

🚧 **In Development** - This parser is planned for future implementation.

## Planned Features

- Parse Recent Documents registry keys
- Extract shell item lists by file extension
- Parse MRU (Most Recently Used) lists
- Extract file access timestamps
- Support for different Windows versions

## Usage (Planned)

```bash
python recent_docs_parser.py -o output.csv NTUSER.DAT
```

## References

- Windows Shell Item format specification
- Registry forensics documentation
