# Windows Shell Items Parser

A comprehensive Python framework for parsing Windows Shell Items from various forensic artifacts.

## Overview

This project provides a unified framework for extracting and analyzing Windows Shell Items from multiple sources including:

- **ShellBags** - Registry-based folder view preferences
- **LNK Files** - Windows shortcut files
- **Jump Lists** - Recent documents and applications
- **Recent Documents** - Registry-based recent file history
- **Thumbcache** - Thumbnail image databases
- **MTP Devices** - Mobile device file references
- **Recycle Bin** - Deleted file information
- **Control Panel** - System configuration access

## Project Structure

```
shellitems/
├── ShellItems.py              # Core shell item parser
├── shellbags/                 # ShellBags artifact parser
│   ├── shellbags.py          # Main shellbags parser
│   ├── BinaryParser.py       # Binary parsing utilities
│   └── known_guids.py        # GUID definitions
├── lnk_files/                # LNK file parsers (planned)
├── jump_lists/               # Jump List parsers (automatic + custom → jumplist)
├── recent_docs/              # Recent Documents parsers (planned)
├── thumbcache/               # Thumbcache parsers (planned)
├── mtp_devices/              # MTP device parsers (planned)
├── recycle_bin/              # Recycle Bin parsers (planned)
├── control_panel/            # Control Panel parsers (planned)
├── tests/                    # Test files and samples
└── libfwsi-20240423/         # Reference implementation
```

## Core Components

### ShellItems.py
The core shell item parser that handles the Windows Shell Item format. This module provides:

- Shell item type detection and parsing
- Support for all documented shell item types
- Extension block parsing
- GUID resolution
- String extraction and encoding handling

### ShellBags Parser
Located in `shellbags/`, this parser extracts folder view preferences from Windows registry hives:

- Parses `NTUSER.DAT` and `UsrClass.dat` registry hives
- Extracts folder view settings and MRU lists
- Provides CSV output for analysis
- Supports all Windows versions from XP to Windows 10

## Usage

### ShellBags Parser
```bash
cd shellbags
python shellbags.py NTUSER.DAT              # default: JSONL on stdout
python shellbags.py NTUSER.DAT -o csv       # analyst CSV opt-in
```

### Core Shell Items Parser
```python
import ShellItems

# Parse shell item data
shell_item_list = ShellItems.SHITEMLIST(data, offset, parent)
shell_item = shell_item_list.get_item(0)
print(shell_item.name())
```

## Features

- **Comprehensive Support**: Handles all documented Windows Shell Item types
- **Multiple Artifacts**: Framework designed for multiple shell item sources
- **Cross-Platform**: Works on Windows, macOS, and Linux
- **Extensible**: Easy to add new artifact parsers
- **Well-Tested**: Extensive testing against real-world data

## Requirements

- Python 3.6+
- YARP (for ShellBags hive open via `processor.parsers.registry.hive_reader`; pinned in the repo root `requirements.txt`)
- Additional dependencies listed in individual artifact folders

## License

This project is licensed under the Apache License 2.0 - see the LICENSE files in individual components for details.

## Contributing

Contributions are welcome! Please see individual artifact folders for specific contribution guidelines.

## References

- [Windows Shell Item format specification](Windows%20Shell%20Item%20format.asciidoc)
- [libfwsi project](https://github.com/libyal/libfwsi)
- [ShellBagsExplorer by Eric Zimmerman](https://ericzimmerman.github.io/)
