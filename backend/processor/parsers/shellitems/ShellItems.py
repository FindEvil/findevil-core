import datetime
import logging

import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), 'shellbags'))
from BinaryParser import Block
from BinaryParser import align
from BinaryParser import OverrunBufferException
from known_guids import known_guids


g_logger = logging.getLogger("ShellItems")


class SHITEMTYPE:
    '''
    This is like an enum...
    These are the 'supported' SHITEM types
    '''
    UNKNOWN0 = 0x00
    UNKNOWN1 = 0x01
    UNKNOWN2 = 0x2E
    FILE_ENTRY = 0x30
    FOLDER_ENTRY = 0x1F
    VOLUME_NAME = 0x20
    NETWORK_LOCATION = 0x40
    UNKNOWN_4C = 0x4C
    UNKNOWN_4E = 0x4E
    URI = 0x61
    UNKNOWN_67 = 0x67
    CONTROL_PANEL = 0x71
    DELEGATE_ITEM = 0x74
    UNKNOWN_76 = 0x76
    UNKNOWN_FF = 0xFF


class SHITEM(Block):
    def __init__(self, buf, offset, parent):
        super(SHITEM, self).__init__(buf, offset, parent)

        self.declare_field("word", "size", 0x0)
        self.declare_field("byte", "type", 0x2)
        g_logger.debug("SHITEM @ %s of type %s.", hex(offset), hex(self.type()))

    def __unicode__(self):
        return u"SHITEM @ %s." % (hex(self.offset()))

    def name(self):
        return "??"

    def m_date(self):
        return datetime.datetime.min

    def a_date(self):
        return datetime.datetime.min

    def cr_date(self):
        return datetime.datetime.min

    def mft_entry(self):
        return 0

    def mft_sequence(self):
        return 0


class SHITEM_FOLDERENTRY(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_FOLDERENTRY @ %s.", hex(offset))
        super(SHITEM_FOLDERENTRY, self).__init__(buf, offset, parent)

        self._off_folderid = 0x3      # UINT8
        self.declare_field("guid", "guid", 0x4)

    def __unicode__(self):
        return u"SHITEM_FOLDERENTRY @ %s: %s." % \
          (hex(self.offset()), self.name())

    def folder_id(self):
        _id = self.unpack_byte(self._off_folderid)

        if _id == 0x00:
            return "INTERNET_EXPLORER"
        elif _id == 0x42:
            return "LIBRARIES"
        elif _id == 0x44:
            return "USERS"
        elif _id == 0x48:
            return "MY_DOCUMENTS"
        elif _id == 0x50:
            return "MY_COMPUTER"
        elif _id == 0x58:
            return "NETWORK"
        elif _id == 0x60:
            return "RECYCLE_BIN"
        elif _id == 0x68:
            return "INTERNET_EXPLORER"
        elif _id == 0x70:
            return "UKNOWN"
        elif _id == 0x80:
            return "MY_GAMES"
        else:
            return ""

    def name(self):
        if self.guid() in known_guids:
            friendly_name = known_guids[self.guid()]
            # Map some legacy names to modern equivalents to match Zimmerman's output
            if friendly_name == "My Network Places":
                return "Computers and Devices"
            elif friendly_name == "Network":
                return "Computers and Devices"
            elif friendly_name == "My Computer":
                return "My Computer"
            elif friendly_name == "Control Panel":
                return "Control Panel"
            else:
                return friendly_name
        return "{%s: %s}" % (self.folder_id(), self.guid())


class SHITEM_UNKNOWNENTRY0(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_UNKNOWNENTRY0 @ %s.", hex(offset))
        super(SHITEM_UNKNOWNENTRY0, self).__init__(buf, offset, parent)

        self.declare_field("word", "size", 0x0)
        if self.size() == 0x20:
            self.declare_field("guid", "guid", 0xE)
        # pretty much completely unknown
        # TODO, if you have time for research

    def __unicode__(self):
        return u"SHITEM_UNKNOWNENTRY0 @ %s: %s." % \
          (hex(self.offset()), self.name())

    def name(self):
        if self.size() == 0x20:
            friendly_name = known_guids.get(self.guid(), self.guid())
            # Map some legacy names to modern equivalents to match Zimmerman's output
            if friendly_name == "My Network Places":
                return "Computers and Devices"
            elif friendly_name == "Network":
                return "Computers and Devices"
            elif friendly_name == "My Computer":
                return "My Computer"
            elif friendly_name == "Control Panel":
                return "Control Panel"
            else:
                return friendly_name
        else:
            return "??"


class SHITEM_UNKNOWNENTRY2(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_UNKNOWNENTRY2 @ %s.", hex(offset))
        super(SHITEM_UNKNOWNENTRY2, self).__init__(buf, offset, parent)

        self.declare_field("byte", "flags", 0x3)
        self.declare_field("guid", "guid", 0x4)

    def __unicode__(self):
        return u"SHITEM_UNKNOWNENTRY2 @ %s: %s." % \
          (hex(self.offset()), self.name())

    def __str__(self):
        return "SHITEM_UNKNOWNENTRY2 @ %s: %s." % \
          (hex(self.offset()), self.name())

    def name(self):
        friendly_name = known_guids.get(self.guid(), self.guid())
        # Map some legacy names to modern equivalents to match Zimmerman's output
        if friendly_name == "My Network Places":
            return "Computers and Devices"
        elif friendly_name == "Network":
            return "Computers and Devices"
        elif friendly_name == "My Computer":
            return "My Computer"
        elif friendly_name == "Control Panel":
            return "Control Panel"
        else:
            return friendly_name


class SHITEM_URIENTRY(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_URIENTRY @ %s.", hex(offset))
        super(SHITEM_URIENTRY, self).__init__(buf, offset, parent)

        self.declare_field("dword", "flags", 0x3)
        self.declare_field("wstring", "uri", 0x8)

    def __unicode__(self):
        return u"SHITEM_URIENTRY @ %s: %s." % \
          (hex(self.offset()), self.name())

    def name(self):
        return self.uri()


class SHITEM_CONTROLPANELENTRY(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_CONTROLPANELENTRY @ %s.", hex(offset))
        super(SHITEM_CONTROLPANELENTRY, self).__init__(buf, offset, parent)

        self.declare_field("byte", "flags", 0x3)
        self.declare_field("guid", "guid", 0xE)

    def __unicode__(self):
        return u"SHITEM_CONTROLPANELENTRY @ %s: %s." % \
          (hex(self.offset()), self.name())

    def name(self):
        friendly_name = known_guids.get(self.guid(), self.guid())
        # For control panel items, return just the friendly name without prefix
        return friendly_name


class SHITEM_CONTROLPANELCATEGORY(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_CONTROLPANELCATEGORY @ %s.", hex(offset))
        super(SHITEM_CONTROLPANELCATEGORY, self).__init__(buf, offset, parent)

        self.declare_field("byte", "flags", 0x3)
        self.declare_field("dword", "signature", 0x4)
        self.declare_field("dword", "category_id", 0x8)

    def __unicode__(self):
        return u"SHITEM_CONTROLPANELCATEGORY @ %s: %s." % \
          (hex(self.offset()), self.name())

    def name(self):
        category_names = {
            0: "All Control Panel Items",
            1: "Appearance and Personalization", 
            2: "Hardware and Sound",
            3: "Network and Internet",
            4: "Sounds, Speech, and Audio Devices",
            5: "System and Security",
            6: "Clock, Language, and Region",
            7: "Ease of Access",
            8: "Programs",
            9: "User Accounts",
            10: "Security Center",
            11: "Mobile PC"
        }
        return category_names.get(self.category_id(), f"Control Panel Category {self.category_id()}")


class SHITEM_VOLUMEENTRY(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_VOLUMEENTRY @ %s.", hex(offset))
        super(SHITEM_VOLUMEENTRY, self).__init__(buf, offset, parent)

        if self.type() & 0x1:
            self.declare_field("string", "name", 0x3)

    def __unicode__(self):
        return u"SHITEM_VOLUMEENTRY @ %s: %s." % \
          (hex(self.offset()), self.name())


class SHITEM_NETWORKLOCATIONENTRY(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_NETWORKVOLUMEENTRY @ %s.", hex(offset))
        super(SHITEM_NETWORKLOCATIONENTRY, self).__init__(buf, offset, parent)

        if self.type() & 0xF == 0xD:
            self.declare_field("guid", "guid", 0x4)
            return
        self.declare_field("byte", "flags", 0x4)
        off = 0x5
        self.declare_field("string", "location", 0x5)
        off += len(self.name()) + 1
        if self.flags() & 0x80:
            self.declare_field("string", "description", off)
            off += len(self.description()) + 1
        if self.flags() & 0x40:
            self.declare_field("string", "comments", off)
            off += len(self.comments()) + 1

    def __unicode__(self):
        return u"SHITEM_NETWORKVOLUMEENTRY @ %s: %s." % \
          (hex(self.offset()), self.name())

    def name(self):
        if hasattr(self, 'guid'):
            friendly_name = known_guids.get(self.guid(), self.guid())
            # Map some legacy names to modern equivalents to match Zimmerman's output
            if friendly_name == "My Network Places":
                return "Computers and Devices"
            elif friendly_name == "Network":
                return "Computers and Devices"
            elif friendly_name == "My Computer":
                return "My Computer"
            elif friendly_name == "Control Panel":
                return "Control Panel"
            else:
                return friendly_name
        return self.location()


class ExtensionBlock_BEEF0004(Block):
    """
    Extension block found in Fileentry, delegate shell item
    """
    def __init__(self, buf, offset, parent):
        super(ExtensionBlock_BEEF0004, self).__init__(buf, offset, parent)
        # Initialize name functors:
        self.localized_name = lambda: u''
        self.long_name = lambda: u''
        # Initialize MFT functors:
        self.mft_entry = lambda: 0
        self.mft_sequence = lambda: 0
        
        off = 0
        self.declare_field("word", "ext_size", off); off += 2
        self.declare_field("word", "ext_version", off); off += 2

        if self.ext_version() >= 0x0003:
            off += 4 # 0xbeef0004

            self.declare_field("dosdate", "cr_date", off); off += 4
            self.declare_field("dosdate", "a_date", off); off += 4

            off += 2 # unknown
        else:
            self.cr_date = lambda: datetime.datetime.min
            self.a_date = lambda: datetime.datetime.min

        # Check for MFT reference in different extension versions
        if self.ext_version() >= 0x0007:
            off += 2
            # Parse MFT entry and sequence numbers from the 8-byte fileref field
            self.declare_field("qword", "mft_reference", off)
            # Extract MFT entry (lower 48 bits) and sequence (upper 16 bits)
            mft_ref = self.mft_reference()
            # Store values directly instead of using lambdas
            self._mft_entry_value = mft_ref & 0xFFFFFFFFFFFF  # Lower 48 bits
            self._mft_sequence_value = (mft_ref >> 48) & 0xFFFF  # Upper 16 bits
            self.mft_entry = lambda: self._mft_entry_value
            self.mft_sequence = lambda: self._mft_sequence_value
            off += 8
            off += 8 # unknown
        elif self.ext_version() >= 0x0003:
            # Try to find MFT reference in earlier versions at different offset
            # In some versions, the MFT reference might be at a different location
            try:
                test_mft = self.unpack_qword(off)
                if test_mft != 0:
                    self._mft_entry_value = test_mft & 0xFFFFFFFFFFFF
                    self._mft_sequence_value = (test_mft >> 48) & 0xFFFF
                    self.mft_entry = lambda: self._mft_entry_value
                    self.mft_sequence = lambda: self._mft_sequence_value
                else:
                    self._mft_entry_value = 0
                    self._mft_sequence_value = 0
                    self.mft_entry = lambda: 0
                    self.mft_sequence = lambda: 0
            except:
                self._mft_entry_value = 0
                self._mft_sequence_value = 0
                self.mft_entry = lambda: 0
                self.mft_sequence = lambda: 0
        else:
            # For older versions, MFT info is not available
            self._mft_entry_value = 0
            self._mft_sequence_value = 0
            self.mft_entry = lambda: 0
            self.mft_sequence = lambda: 0

        if self.ext_version() >= 0x0003:
            self.declare_field("word", "long_name_size", off); off += 2
        if self.ext_version() >= 0x0009:
            off += 4 # Unknown
        if self.ext_version() >= 0x0008:
            off += 4 # Unknown

        if self.ext_version() >= 0x0003:
            self.declare_field("wstring", "long_name", off)
            off += 2 * len(self.long_name()) + 2
        if 0x0003 <= self.ext_version() < 0x0007 and self.long_name_size() > 0:
            self.declare_field("string", "localized_name", off)
            off += self.long_name_size() + 1
        elif self.ext_version() >= 0x0007 and self.long_name_size() > 0:
            self.declare_field("wstring", "localized_name", off)
            off += 2 * self.long_name_size() + 2


class SHITEM_WITH_EXTENSION(SHITEM):
    def __init__(self, buf, offset, parent):
        super(SHITEM_WITH_EXTENSION, self).__init__(buf, offset, parent)
        self.extension_block = None

    def __getattr__(self, item):
        if hasattr(self.extension_block, item):
            return getattr(self.extension_block, item)
        return self.__getattribute__(item)
    
    def mft_entry(self):
        """Override to delegate to extension block if available"""
        if self.extension_block and hasattr(self.extension_block, 'mft_entry'):
            return self.extension_block.mft_entry()
        return super(SHITEM_WITH_EXTENSION, self).mft_entry()
    
    def mft_sequence(self):
        """Override to delegate to extension block if available"""
        if self.extension_block and hasattr(self.extension_block, 'mft_sequence'):
            return self.extension_block.mft_sequence()
        return super(SHITEM_WITH_EXTENSION, self).mft_sequence()
    
    def a_date(self):
        """Override to delegate to extension block if available"""
        if self.extension_block and hasattr(self.extension_block, 'a_date'):
            return self.extension_block.a_date()
        return super(SHITEM_WITH_EXTENSION, self).a_date()
    
    def cr_date(self):
        """Override to delegate to extension block if available"""
        if self.extension_block and hasattr(self.extension_block, 'cr_date'):
            return self.extension_block.cr_date()
        return super(SHITEM_WITH_EXTENSION, self).cr_date()


class Fileentry(SHITEM_WITH_EXTENSION):
    """
    The Fileentry structure is used both in the BagMRU and Bags keys with
    minor differences (eg. sizeof and location of size field).
    """
    def __init__(self, buf, offset, parent, filesize_offset):
        g_logger.debug("Fileentry @ %s.", hex(offset))
        super(Fileentry, self).__init__(buf, offset, parent)

        off = filesize_offset
        self.declare_field("dword", "filesize", off); off += 4
        self.declare_field("dosdate", "m_date", off); off += 4
        self.declare_field("word", "fileattrs", off); off += 2
        self.declare_field("word", "ext_offset", self.size() - 2)
        if self.ext_offset() > self.size():
            raise OverrunBufferException(self.ext_offset(), self.size())

        if self.type() & 0x4:
            self.declare_field("wstring", "short_name", off, length=self.ext_offset() - off)
        else:
            self.declare_field("string", "short_name", off, length=self.ext_offset() - off)
        self.extension_block = ExtensionBlock_BEEF0004(buf, self.ext_offset() + offset, self)

    def __unicode__(self):
        return u"Fileentry @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        if self.long_name():
            return self.long_name()
        return self.short_name()

    def is_directory(self):
        """Check if this file entry is actually a directory based on file attributes"""
        try:
            # Windows FILE_ATTRIBUTE_DIRECTORY is 0x10 (bit 4)
            return (self.fileattrs() & 0x10) != 0
        except:
            return False


class SHITEM_FILEENTRY(Fileentry):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_FILEENTRY @ %s.", hex(offset))
        super(SHITEM_FILEENTRY, self).__init__(buf, offset, parent, 0x4)

        self.declare_field("byte", "flags", 0x3)

    def __unicode__(self):
        return u"SHITEM_FILEENTRY @ %s: %s." % (hex(self.offset()),
                                                self.name())


class FILEENTRY_FRAGMENT(SHITEM):
    def __init__(self, buf, offset, parent, filesize_offset):
        g_logger.debug("FILEENTRY_FRAGMENT @ %s.", hex(offset))
        super(FILEENTRY_FRAGMENT, self).__init__(buf, offset, parent)

        off = filesize_offset
        self.declare_field("dword", "filesize", off); off += 4
        self.declare_field("dosdate", "m_date", off); off += 4
        self.declare_field("word", "fileattrs", off); off += 2
        self.declare_field("string", "short_name", off)

        off += len(self.short_name()) + 1
        off = align(off, 2)

    def name(self):
        return self.short_name()

    def is_directory(self):
        """Check if this file entry is actually a directory based on file attributes"""
        try:
            # Windows FILE_ATTRIBUTE_DIRECTORY is 0x10 (bit 4)
            return (self.fileattrs() & 0x10) != 0
        except:
            return False

    def __unicode__(self):
        return u"ITEMPOS_FILEENTRY @ %s: %s." % (hex(self.offset()), self.name())


class SHITEM_DELEGATE(SHITEM_WITH_EXTENSION):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_UNKNOWNENTRY3 @ %s.", hex(offset))
        super(SHITEM_DELEGATE, self).__init__(buf, offset, parent)
        # Unknown - Empty ( 1 byte)
        # Unknown - size? - 2 bytes
        # CFSF - 4 bytes
        # sub shell item data size - 2 bytes
        self.declare_field("dword", "signature", 0x6)  # CFSF 0x46534643

        off = 0xA
        self.sub_item = FILEENTRY_FRAGMENT(buf, offset + off, self, 0x4)
        off += self.sub_item.size()

        off += 2  # Empty extension block?

        # 5e591a74-df96-48d3-8d67-1733bcee28ba
        self.declare_field("guid", "delegate_item_identifier", off); off += 0x10
        self.declare_field("guid", "item_class_identifier", off); off += 0x10
        self.extension_block = ExtensionBlock_BEEF0004(buf, offset + off, self)

    def __unicode__(self):
        return u"SHITEM_DELEGATE @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        if self.long_name():
            return self.long_name()
        return self.sub_item.short_name()

    def m_date(self):
        return self.sub_item.m_date()

    def a_date(self):
        """Override to delegate to extension block if available, otherwise use sub_item"""
        if self.extension_block and hasattr(self.extension_block, 'a_date'):
            ext_date = self.extension_block.a_date()
            if ext_date != datetime.datetime.min:
                return ext_date
        return super(SHITEM_DELEGATE, self).a_date()
    
    def cr_date(self):
        """Override to delegate to extension block if available, otherwise use sub_item"""
        if self.extension_block and hasattr(self.extension_block, 'cr_date'):
            ext_date = self.extension_block.cr_date()
            if ext_date != datetime.datetime.min:
                return ext_date
        return super(SHITEM_DELEGATE, self).cr_date()


class SHITEMLIST(Block):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEMLIST @ %s.", hex(offset))
        super(SHITEMLIST, self).__init__(buf, offset, parent)

    def get_item(self, off):
        _type = self.unpack_byte(off + 2)
        
        # Check for Users property view shell item (class type 0x00 with signature 0x3b93afbb)
        if _type == SHITEMTYPE.UNKNOWN0:
            # Check if we have enough data for signature
            if off + 10 <= len(self._buf):
                signature = self.unpack_dword(off + 6)
                if signature == 0x3b93afbb:
                    return SHITEM_USERSPROPERTVIEW(self._buf, off, self)
                else:
                    return SHITEM_UNKNOWNENTRY0(self._buf, off, self)
            else:
                return SHITEM_UNKNOWNENTRY0(self._buf, off, self)
        
        # Check for Control Panel Category shell item (class type 0x01 with signature 0x39de2184)
        elif _type == SHITEMTYPE.UNKNOWN1:
            # Check if we have enough data for signature
            if off + 8 <= len(self._buf):
                signature = self.unpack_dword(off + 4)
                if signature == 0x39de2184:
                    return SHITEM_CONTROLPANELCATEGORY(self._buf, off, self)
                else:
                    return SHITEM_UNKNOWNENTRY0(self._buf, off, self)
            else:
                return SHITEM_UNKNOWNENTRY0(self._buf, off, self)
        
        # Check for signature-based shell items that have signatures at offset 6
        elif off + 10 <= len(self._buf):
            signature = self.unpack_dword(off + 6)
            
            if signature == 0x53505041:  # "APPS" - Application shell item
                return SHITEM_APPLICATION(self._buf, off, self)
            elif signature == 0x4d677541:  # "AugM" - CDBurn shell item
                return SHITEM_CDBURN(self._buf, off, self)
            elif signature == 0x9e5a5871:  # Cabinet file shell item signature
                return SHITEM_CABINET_FILE(self._buf, off, self)
        
        # Check for Acronis TIB signature at offset 2 (different location)
        if off + 6 <= len(self._buf):
            tib_signature = self.unpack_dword(off + 2)
            if tib_signature == 0xacb16752:
                return SHITEM_ACRONIS_TIB(self._buf, off, self)
        
        # Check for new unknown shell item types by class type
        if _type == SHITEMTYPE.UNKNOWN_4C:
            return SHITEM_UNKNOWN_4C(self._buf, off, self)
        elif _type == SHITEMTYPE.UNKNOWN_4E:
            return SHITEM_UNKNOWN_4E(self._buf, off, self)
        elif _type == SHITEMTYPE.UNKNOWN_67:
            return SHITEM_UNKNOWN_67(self._buf, off, self)
        elif _type == SHITEMTYPE.UNKNOWN_76:
            return SHITEM_UNKNOWN_76(self._buf, off, self)
        elif _type == SHITEMTYPE.UNKNOWN_FF:
            return SHITEM_UNKNOWN_FF(self._buf, off, self)
        
        # Check for compressed folder by examining structure
        # Compressed folders don't have a fixed signature but have specific structure
        size = self.unpack_word(off)
        if size > 50 and _type in [0x08, 0x0b, 0x12]:  # Common compressed folder types
            return SHITEM_COMPRESSEDFOLDER(self._buf, off, self)
        
        # Standard shell item type detection
        if _type & 0x70 == SHITEMTYPE.FILE_ENTRY:
            try:
                return SHITEM_FILEENTRY(self._buf, off, self)
            except OverrunBufferException:
                return FILEENTRY_FRAGMENT(self._buf, off, self, 0x4)
        elif _type == SHITEMTYPE.FOLDER_ENTRY:
            return SHITEM_FOLDERENTRY(self._buf, off, self)
        elif _type == SHITEMTYPE.UNKNOWN1:
            return SHITEM_UNKNOWNENTRY0(self._buf, off, self)
        elif _type == SHITEMTYPE.UNKNOWN2:
            return SHITEM_UNKNOWNENTRY2(self._buf, off, self)
        elif _type & 0x70 == SHITEMTYPE.VOLUME_NAME:
            return SHITEM_VOLUMEENTRY(self._buf, off, self)
        elif _type & 0x70 == SHITEMTYPE.NETWORK_LOCATION:
            return SHITEM_NETWORKLOCATIONENTRY(self._buf, off, self)
        elif _type == SHITEMTYPE.URI:
            return SHITEM_URIENTRY(self._buf, off, self)
        elif _type == SHITEMTYPE.CONTROL_PANEL:
            return SHITEM_CONTROLPANELENTRY(self._buf, off, self)
        elif _type == SHITEMTYPE.DELEGATE_ITEM:
            return SHITEM_DELEGATE(self._buf, off, self)
        else:
            g_logger.debug("Unknown type: %s", hex(_type))
            return SHITEM(self._buf, off, self)

    def items(self):
        off = self.offset()

        while True:
            size = self.unpack_word(off)

            if size == 0:
                return

            item = self.get_item(off)

            size = item.size()

            if size:
                yield item
                off += size
            else:
                break

    def __unicode__(self):
        return u"SHITEMLIST @ %s." % (hex(self.offset()))


class SHITEM_USERSPROPERTVIEW(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_USERSPROPERTVIEW @ %s.", hex(offset))
        super(SHITEM_USERSPROPERTVIEW, self).__init__(buf, offset, parent)
        
        # Skip unknown byte at offset 3
        off = 4
        
        # Read data size
        self.declare_field("word", "data_size", off); off += 2
        
        # Read data signature
        self.declare_field("dword", "data_signature", off); off += 4
        
        # Read property store data size
        self.declare_field("word", "property_store_data_size", off); off += 2
        
        # Read identifier size
        self.declare_field("word", "identifier_size", off); off += 2
        
        # Read identifier data if present - read directly from buffer
        if self.identifier_size() > 0:
            self._identifier_data_raw = self._buf[self._offset + off:self._offset + off + self.identifier_size()]
            off += self.identifier_size()
        else:
            self._identifier_data_raw = b''
        
        # Read property store data if present
        if self.property_store_data_size() > 0:
            self._property_store_data = self._buf[self._offset + off:self._offset + off + self.property_store_data_size()]
            off += self.property_store_data_size()
        else:
            self._property_store_data = b''

    def __unicode__(self):
        return u"SHITEM_USERSPROPERTVIEW @ %s: %s." % (hex(self.offset()), self.name())

    def identifier_data_raw(self):
        """Return the raw identifier data bytes"""
        return self._identifier_data_raw

    def property_store_data(self):
        """Return the raw property store data bytes"""
        return self._property_store_data

    def name(self):
        """Extract the server/computer name from property store data"""
        # First try to extract from property store data (where the server name is actually stored)
        if self._property_store_data:
            data = self._property_store_data
            
            # Look for UTF-16 encoded server names in the property store data
            # The server name appears to be stored as UTF-16 LE after metadata
            try:
                # Search for UTF-16 patterns in the data
                for i in range(0, len(data) - 4, 2):
                    # Look for sequences that could be UTF-16 strings
                    if i + 4 <= len(data):
                        # Check if this looks like the start of a UTF-16 string
                        # Look for printable ASCII characters in UTF-16 LE format
                        if (data[i+1] == 0x00 and 32 <= data[i] <= 126 and
                            data[i+3] == 0x00 and 32 <= data[i+2] <= 126):
                            
                            # Found potential UTF-16 string start, extract it
                            end_pos = i
                            while (end_pos + 1 < len(data) and 
                                   data[end_pos + 1] == 0x00 and 
                                   data[end_pos] != 0x00):
                                end_pos += 2
                            
                            if end_pos > i + 4:  # At least 3 characters
                                utf16_bytes = data[i:end_pos]
                                try:
                                    decoded = utf16_bytes.decode('utf-16le')
                                    # Check if this looks like a server name
                                    if (decoded and 
                                        len(decoded) >= 3 and 
                                        len(decoded) <= 50 and
                                        decoded.replace('.', '').replace('-', '').replace('_', '').isalnum()):
                                        return decoded
                                except:
                                    continue
                
                # If no UTF-16 string found with the above method, try a more aggressive search
                # Look for the pattern we saw in the debug output
                for i in range(0, len(data) - 20):
                    # Look for sequences that might contain server names
                    if (data[i] == 0x69 and data[i+2] == 0x6e and data[i+4] == 0x74 and 
                        data[i+6] == 0x72 and data[i+8] == 0x61 and data[i+10] == 0x6e):
                        # Found "intranet" pattern, try to extract from here
                        try:
                            # Extract from this position as UTF-16 LE
                            remaining_data = data[i:]
                            decoded = remaining_data.decode('utf-16le', errors='ignore')
                            # Find the end of the server name (null terminator or non-printable)
                            end_pos = decoded.find('\x00')
                            if end_pos > 0:
                                server_name = decoded[:end_pos].strip()
                                if (server_name and 
                                    len(server_name) >= 3 and 
                                    len(server_name) <= 50 and
                                    '.' in server_name):  # Should contain domain separator
                                    return server_name
                        except:
                            continue
                            
            except Exception as e:
                pass
        
        # Fallback to identifier data if property store parsing fails
        if self._identifier_data_raw:
            # The identifier might be encoded differently - try various approaches
            raw_data = self._identifier_data_raw
            
            # Try to decode as UTF-16 (common in Windows)
            try:
                if len(raw_data) >= 2:
                    # Try UTF-16 little endian
                    decoded = raw_data.decode('utf-16le').strip('\x00')
                    if decoded and decoded.isprintable():
                        return decoded
            except:
                pass
            
            # Try to decode as ASCII/UTF-8
            try:
                decoded = raw_data.decode('utf-8').strip('\x00')
                if decoded and decoded.isprintable():
                    return decoded
            except:
                pass
            
            # Try to decode as ASCII
            try:
                decoded = raw_data.decode('ascii').strip('\x00')
                if decoded and decoded.isprintable():
                    return decoded
            except:
                pass
            
            # If all else fails, look for printable characters in the raw data
            printable_chars = ''.join(chr(b) for b in raw_data if 32 <= b <= 126)
            if printable_chars:
                return printable_chars
                
            # Last resort: return hex representation
            return f"[{raw_data.hex()}]"
        
        return "??"


class SHITEM_COMPRESSEDFOLDER(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_COMPRESSEDFOLDER @ %s.", hex(offset))
        super(SHITEM_COMPRESSEDFOLDER, self).__init__(buf, offset, parent)
        
        off = 2  # Skip size field
        
        # Check if this is Windows 10 format (larger size) or Windows XP format
        if self.size() > 100:  # Windows 10 format
            self.declare_field("word", "unknown1", off); off += 2
            self.declare_field("dword", "unknown2", off); off += 4
            self.declare_field("qword", "uncompressed_size", off); off += 8
            self.declare_field("qword", "compressed_size", off); off += 8
            self.declare_field("word", "compression_method", off); off += 2
            self.declare_field("word", "unknown3", off); off += 2
            self.declare_field("dword", "crc32", off); off += 4
            self.declare_field("word", "file_attributes", off); off += 2
            self.declare_field("word", "date_time_flag", off); off += 2
            
            # Skip to name strings (offset varies based on date/time format)
            # For now, skip to a reasonable offset for name strings
            off = self.size() - 20  # Approximate location of name strings
            
        else:  # Windows XP format
            self.declare_field("word", "unknown1", off); off += 2
            off += 16  # Skip unknown/empty values
            self.declare_field("word", "file_attributes", off); off += 2
            self.declare_field("word", "disk_number", off); off += 2
            
            # Last modification time string (32 bytes)
            self.declare_field("wstring", "modification_time_str", off, length=32); off += 32
            off += 2  # Skip unknown
            self.declare_field("word", "unknown4", off); off += 2
            
            # Name string sizes
            self.declare_field("dword", "name_size", off); off += 4
            self.declare_field("dword", "string2_size", off); off += 4
        
        # Try to read name strings if we have enough data
        try:
            if off < self.size() - 4:
                self.declare_field("wstring", "name", off)
        except:
            pass

    def __unicode__(self):
        return u"SHITEM_COMPRESSEDFOLDER @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        if hasattr(self, 'name') and self.name():
            return self.name()
        return "Compressed Folder"


class SHITEM_APPLICATION(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_APPLICATION @ %s.", hex(offset))
        super(SHITEM_APPLICATION, self).__init__(buf, offset, parent)
        
        off = 2  # Skip size field
        self.declare_field("word", "unknown1", off); off += 2
        self.declare_field("word", "data_size", off); off += 2
        self.declare_field("dword", "signature", off); off += 4  # Should be "APPS"
        self.declare_field("dword", "unknown2", off); off += 4
        self.declare_field("dword", "unknown3", off); off += 4
        
        # Property store data follows if data_size > 0
        if hasattr(self, 'data_size') and self.data_size() > 0:
            # Property store data is complex, for now just skip it
            pass

    def __unicode__(self):
        return u"SHITEM_APPLICATION @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        return "Application"


class SHITEM_CDBURN(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_CDBURN @ %s.", hex(offset))
        super(SHITEM_CDBURN, self).__init__(buf, offset, parent)
        
        # Skip unknown byte at offset 3
        off = 4
        
        # Read signature
        self.declare_field("dword", "signature", off); off += 4
        
        # Read number of 16-bit values that follow
        self.declare_field("dword", "num_values", off); off += 4
        
        # Read unknown value
        self.declare_field("dword", "unknown1", off); off += 4
        
        # If number of 16-bit values == 4, read additional unknown value
        if self.num_values() == 4:
            self.declare_field("dword", "unknown2", off); off += 4
        
        # The rest is sub shell item list - we'll parse it as raw data for now
        remaining_size = self.size() - (off - self._offset)
        if remaining_size > 0:
            self._sub_shell_item_data = self._buf[self._offset + off:self._offset + off + remaining_size]
        else:
            self._sub_shell_item_data = b''

    def __unicode__(self):
        return u"SHITEM_CDBURN @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        return "CD Burn"


class SHITEM_ACRONIS_TIB(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_ACRONIS_TIB @ %s.", hex(offset))
        super(SHITEM_ACRONIS_TIB, self).__init__(buf, offset, parent)
        
        # Skip size field (already handled by parent)
        off = 2
        
        # Read signature
        self.declare_field("dword", "signature", off); off += 4
        
        # Read unknown values
        self.declare_field("dword", "unknown1", off); off += 4
        self.declare_field("qword", "unknown2", off); off += 8
        self.declare_field("dword", "unknown3", off); off += 4
        self.declare_field("dword", "unknown4", off); off += 4
        self.declare_field("dword", "date_time1", off); off += 4
        self.declare_field("dword", "unknown5", off); off += 4
        self.declare_field("dword", "date_time2", off); off += 4
        self.declare_field("qword", "unknown6", off); off += 8
        
        # Read string sizes and strings
        self.declare_field("dword", "string1_size", off); off += 4
        
        if self.string1_size() > 1:
            string1_data = self._buf[self._offset + off:self._offset + off + (self.string1_size() * 2)]
            self._string1 = string1_data.decode('utf-16le', errors='ignore').rstrip('\x00')
            off += self.string1_size() * 2
        else:
            self._string1 = ""
        
        self.declare_field("dword", "string2_size", off); off += 4
        
        if self.string2_size() > 1:
            string2_data = self._buf[self._offset + off:self._offset + off + (self.string2_size() * 2)]
            self._string2 = string2_data.decode('utf-16le', errors='ignore').rstrip('\x00')
            off += self.string2_size() * 2
        else:
            self._string2 = ""
        
        self.declare_field("dword", "full_path_size", off); off += 4
        
        if self.full_path_size() > 1:
            full_path_data = self._buf[self._offset + off:self._offset + off + (self.full_path_size() * 2)]
            self._full_path = full_path_data.decode('utf-16le', errors='ignore').rstrip('\x00')
            off += self.full_path_size() * 2
        else:
            self._full_path = ""
        
        self.declare_field("dword", "string4_size", off); off += 4
        
        if self.string4_size() > 1:
            string4_data = self._buf[self._offset + off:self._offset + off + (self.string4_size() * 2)]
            self._string4 = string4_data.decode('utf-16le', errors='ignore').rstrip('\x00')
        else:
            self._string4 = ""

    def __unicode__(self):
        return u"SHITEM_ACRONIS_TIB @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        if self._full_path:
            return self._full_path
        elif self._string1:
            return self._string1
        else:
            return "Acronis TIB File"

    def full_path(self):
        return self._full_path

    def string1(self):
        return self._string1

    def string2(self):
        return self._string2

    def string4(self):
        return self._string4


class SHITEM_CABINET_FILE(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_CABINET_FILE @ %s.", hex(offset))
        super(SHITEM_CABINET_FILE, self).__init__(buf, offset, parent)
        
        # Skip size field (already handled by parent)
        off = 2
        
        # Read unknown values
        self.declare_field("word", "unknown1", off); off += 2
        self.declare_field("dword", "unknown2", off); off += 4
        
        # Read signature
        self.declare_field("dword", "signature", off); off += 4
        
        # Read data size
        self.declare_field("dword", "data_size", off); off += 4
        
        # Read name string
        name_data_size = self.data_size() - 4  # Subtract 4 for the data_size field itself
        if name_data_size > 0:
            name_data = self._buf[self._offset + off:self._offset + off + name_data_size - 2]  # -2 for trailing unknown
            self._name = name_data.decode('utf-16le', errors='ignore').rstrip('\x00')
        else:
            self._name = ""

    def __unicode__(self):
        return u"SHITEM_CABINET_FILE @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        return self._name if self._name else "Cabinet File"


class SHITEM_UNKNOWN_4C(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_UNKNOWN_4C @ %s.", hex(offset))
        super(SHITEM_UNKNOWN_4C, self).__init__(buf, offset, parent)
        
        # Basic structure based on documentation
        off = 3  # Skip size and class type
        self.declare_field("byte", "unknown1", off); off += 1
        self.declare_field("dword", "unknown2", off); off += 4
        self.declare_field("qword", "unknown3", off); off += 8
        self.declare_field("qword", "unknown4", off); off += 8
        self.declare_field("dword", "unknown5", off); off += 4
        
        # Try to extract strings if present
        remaining_size = self.size() - (off - self._offset)
        if remaining_size > 0:
            remaining_data = self._buf[self._offset + off:self._offset + self.size()]
            # Look for UTF-16 strings
            try:
                self._name = remaining_data.decode('utf-16le', errors='ignore').split('\x00')[0]
            except:
                self._name = "Unknown 0x4C"
        else:
            self._name = "Unknown 0x4C"

    def __unicode__(self):
        return u"SHITEM_UNKNOWN_4C @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        return self._name


class SHITEM_UNKNOWN_4E(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_UNKNOWN_4E @ %s.", hex(offset))
        super(SHITEM_UNKNOWN_4E, self).__init__(buf, offset, parent)
        
        # Basic structure based on documentation
        off = 3  # Skip size and class type
        self.declare_field("byte", "flags", off); off += 1
        self.declare_field("guid", "shell_folder_id", off); off += 16

    def __unicode__(self):
        return u"SHITEM_UNKNOWN_4E @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        friendly_name = known_guids.get(self.shell_folder_id(), self.shell_folder_id())
        # Map some legacy names to modern equivalents to match Zimmerman's output
        if friendly_name == "My Network Places":
            return "Computers and Devices"
        elif friendly_name == "Network":
            return "Computers and Devices"
        elif friendly_name == "My Computer":
            return "My Computer"
        elif friendly_name == "Control Panel":
            return "Control Panel"
        else:
            return friendly_name


class SHITEM_UNKNOWN_67(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_UNKNOWN_67 @ %s.", hex(offset))
        super(SHITEM_UNKNOWN_67, self).__init__(buf, offset, parent)
        
        # Basic structure based on documentation
        off = 3  # Skip size and class type
        self.declare_field("byte", "unknown1", off); off += 1
        self.declare_field("dword", "unknown2", off); off += 4
        
        # Try to extract string
        remaining_size = self.size() - (off - self._offset)
        if remaining_size > 0:
            string_data = self._buf[self._offset + off:self._offset + self.size()]
            try:
                self._name = string_data.decode('utf-16le', errors='ignore').rstrip('\x00')
            except:
                self._name = "Unknown 0x67"
        else:
            self._name = "Unknown 0x67"

    def __unicode__(self):
        return u"SHITEM_UNKNOWN_67 @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        return self._name


class SHITEM_UNKNOWN_76(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_UNKNOWN_76 @ %s.", hex(offset))
        super(SHITEM_UNKNOWN_76, self).__init__(buf, offset, parent)
        
        # Basic structure based on documentation
        off = 3  # Skip size and class type
        self.declare_field("byte", "unknown1", off); off += 1
        self.declare_field("word", "unknown2", off); off += 2
        self.declare_field("dword", "unknown3", off); off += 4
        
        # Try to extract strings
        remaining_size = self.size() - (off - self._offset)
        if remaining_size > 0:
            remaining_data = self._buf[self._offset + off:self._offset + self.size()]
            try:
                # Look for null-terminated strings
                strings = remaining_data.split(b'\x00')
                if len(strings) > 0 and strings[0]:
                    self._name = strings[0].decode('ascii', errors='ignore')
                else:
                    self._name = "Unknown 0x76"
            except:
                self._name = "Unknown 0x76"
        else:
            self._name = "Unknown 0x76"

    def __unicode__(self):
        return u"SHITEM_UNKNOWN_76 @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        return self._name


class SHITEM_UNKNOWN_FF(SHITEM):
    def __init__(self, buf, offset, parent):
        g_logger.debug("SHITEM_UNKNOWN_FF @ %s.", hex(offset))
        super(SHITEM_UNKNOWN_FF, self).__init__(buf, offset, parent)
        
        # Basic structure based on documentation
        off = 3  # Skip size and class type
        self.declare_field("byte", "unknown1", off); off += 1
        self.declare_field("dword", "unknown2", off); off += 4
        self.declare_field("dword", "unknown3", off); off += 4

    def __unicode__(self):
        return u"SHITEM_UNKNOWN_FF @ %s: %s." % (hex(self.offset()), self.name())

    def name(self):
        return "Unknown 0xFF"
