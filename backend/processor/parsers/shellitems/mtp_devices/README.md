# MTP Devices Parser

Parser for MTP (Media Transfer Protocol) device shell items found in BagMRU and LNK files.

## Overview

MTP storage device shell items are found in Windows 7+ systems and contain references to files on mobile devices connected via MTP.

## Status

🚧 **In Development** - This parser is planned for future implementation.

## Planned Features

- Parse MTP storage device shell items
- Extract device information and file references
- Parse MTP volume and file entry shell items
- Extract device connection timestamps
- Support for various MTP device types

## Usage (Planned)

```bash
python mtp_parser.py -o output.csv NTUSER.DAT UsrClass.dat
```

## References

- Windows Shell Item format specification
- MTP protocol documentation
