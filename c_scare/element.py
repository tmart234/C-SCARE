# SPDX-License-Identifier: GPL-2.0-only
"""
DICOM Element and Dataset - Core building blocks.

Scapy-like API for building DICOM data structures with full byte control.

Example:
    from c_scare.element import Element, Dataset

    ds = (Dataset()
        / Element(0x0010, 0x0010, 'PN', 'Doe^John')
        / Element.raw(tag=0x00100020, vr='XX', value=b'fuzz')
    )
"""

import struct
from dataclasses import dataclass, field
from io import BytesIO
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

from pydicom.multival import MultiValue
from pydicom.valuerep import PersonName

try:
    from pydicom.valuerep import EXPLICIT_VR_LENGTH_32
    _LONG_LENGTH_VRS = {str(v) for v in EXPLICIT_VR_LENGTH_32}
except ImportError:
    _LONG_LENGTH_VRS = {'OB', 'OD', 'OF', 'OL', 'OW', 'SQ', 'UC', 'UN', 'UR', 'UT', 'OV', 'SV', 'UV'}

__all__ = [
    'Element', 'Dataset', 'Sequence', 'VR', 'Tag',
    'hexdump',
]


# =============================================================================
# Tag Helper
# =============================================================================

class Tag:
    """DICOM Tag helper."""
    
    def __init__(self, group_or_combined, element=None):
        if element is not None:
            self.group = group_or_combined
            self.element = element
        elif isinstance(group_or_combined, tuple):
            self.group, self.element = group_or_combined
        elif isinstance(group_or_combined, int): # Safe (defined before property)
            self.group = (group_or_combined >> 16) & 0xFFFF
            self.element = group_or_combined & 0xFFFF
        elif isinstance(group_or_combined, bytes):
            self.group = struct.unpack('<H', group_or_combined[0:2])[0]
            self.element = struct.unpack('<H', group_or_combined[2:4])[0]
        else:
            raise ValueError(f"Invalid tag: {group_or_combined}")
    
    @property
    def as_int(self) -> int:  # <--- RENAMED from 'int'
        return (self.group << 16) | self.element
    
    @property
    def tuple(self) -> Tuple[int, int]: # Now 'int' correctly refers to the type
        return (self.group, self.element)
    
    def encode(self, little_endian: bool = True) -> bytes:
        fmt = '<HH' if little_endian else '>HH'
        return struct.pack(fmt, self.group, self.element)
    
    def __eq__(self, other):
        if isinstance(other, Tag):
            return self.as_int == other.as_int  # <--- Updated
        elif isinstance(other, tuple):
            return self.tuple == other
        elif isinstance(other, int): # Now works correctly!
            return self.as_int == other         # <--- Updated
        return False
    
    def __hash__(self):
        return hash(self.as_int)  # <--- Updated
    
    def __repr__(self):
        return f'({self.group:04X},{self.element:04X})'
    
    @property
    def keyword(self) -> str:
        """Get DICOM keyword (requires pydicom)."""
        try:
            from pydicom.datadict import keyword_for_tag
            return keyword_for_tag(self.tuple) or ''
        except ImportError:
            return ''

# =============================================================================
# VR Definitions
# =============================================================================

class VR:
    """DICOM Value Representations — kept minimal for the encoder."""

    # VRs that use 4-byte length in explicit VR encoding (PS3.5 Section 7.1.2)
    # Sourced from pydicom.valuerep.EXPLICIT_VR_LENGTH_32 when available.
    LONG_LENGTH = _LONG_LENGTH_VRS

    @classmethod
    def uses_long_length(cls, vr: str) -> bool:
        return vr.upper() in cls.LONG_LENGTH


# VRs padded to even length with a NULL byte rather than a trailing space
# (PS3.5 §6.2). UI is null-padded; binary/"other" VRs are byte streams, so a
# trailing space would be a data byte rather than filler. Verified against
# pydicom's writer for every VR in test_pydicom_parity.
_NULL_PAD_VRS = frozenset({
    'UI',
    # "Other" byte-stream VRs, all null-padded.
    'OB', 'OW', 'OF', 'OD', 'OL', 'OV',
    # Unknown content: the correct pad byte is unknowable, so use NULL.
    'UN',
})


def pad_to_even(val_bytes: bytes, vr: str) -> bytes:
    """Pad a value to an even byte length per the VR's padding rule.

    Shared by the dataset encoder (:meth:`Element.encode`) and the pydicom
    bridge (:class:`c_scare.corruptor.Corruptor`) so both agree on padding.
    """
    if len(val_bytes) % 2 == 0:
        return val_bytes
    return val_bytes + (b'\x00' if vr.upper() in _NULL_PAD_VRS else b' ')


def encode_vr_length(vr: str, length: int, implicit_vr: bool,
                     little_endian: bool, raw_vr: Optional[bytes] = None,
                     long_form: Optional[bool] = None) -> bytes:
    """Encode the VR + length header for one element (PS3.5 §7.1.2).

    Implicit VR emits a bare 4-byte length; explicit VR emits the 2-byte VR
    followed by either a 2-byte length or (long form) a 2-byte reserved field
    plus a 4-byte length. ``long_form`` selects the explicit-VR layout; when
    ``None`` it defaults to "long VR, or length overflows 16 bits". Callers that
    want a length value to be *truncated* into the 2-byte field (a deliberate
    length/value-mismatch malformation) pass ``long_form=False`` explicitly.
    Shared by ``Element.encode`` and the Corruptor so the long-VR set and the
    header layout live in one place.
    """
    endian = '<' if little_endian else '>'
    if implicit_vr:
        return struct.pack(endian + 'I', length)
    out = (raw_vr[:2].ljust(2, b' ') if raw_vr
           else vr[:2].ljust(2).encode('ascii', errors='replace'))
    if long_form is None:
        long_form = VR.uses_long_length(vr) or length > 0xFFFF
    if long_form:
        return out + b'\x00\x00' + struct.pack(endian + 'I', length)
    return out + struct.pack(endian + 'H', length & 0xFFFF)


# =============================================================================
# Element Class
# =============================================================================

@dataclass
class Element:
    """
    DICOM Data Element with full byte control.
    
    Normal usage:
        Element(0x0010, 0x0010, 'PN', 'Doe^John')
        Element((0x0010, 0x0010), 'PN', 'Doe^John')
        Element(0x00100010, 'PN', 'Doe^John')
    
    Raw/fuzzing usage (override anything):
        Element.raw(
            tag=0x00100010,      # or tuple, or bytes
            vr='XX',             # any 2 chars
            value=b'payload',
            length=0xDEAD,       # lie about length
        )
    """
    
    tag: Tag
    vr: str
    value: Any
    
    # Override fields for fuzzing
    _raw_tag: bytes = field(default=None, repr=False)
    _raw_vr: bytes = field(default=None, repr=False)
    _raw_length: int = field(default=None, repr=False)
    _raw_value: bytes = field(default=None, repr=False)
    
    def __init__(self, group_or_tag, element_or_vr=None, vr_or_value=None, value=None):
        """Flexible constructor."""
        if isinstance(group_or_tag, Element):
            # Copy constructor
            self.tag = group_or_tag.tag
            self.vr = group_or_tag.vr
            self.value = group_or_tag.value
            self._raw_tag = group_or_tag._raw_tag
            self._raw_vr = group_or_tag._raw_vr
            self._raw_length = group_or_tag._raw_length
            self._raw_value = group_or_tag._raw_value
            return
            
        # Parse flexible arguments
        if isinstance(group_or_tag, tuple):
            self.tag = Tag(group_or_tag)
            self.vr = element_or_vr
            self.value = vr_or_value
        elif isinstance(group_or_tag, int) and group_or_tag > 0xFFFF:
            self.tag = Tag(group_or_tag)
            self.vr = element_or_vr
            self.value = vr_or_value
        else:
            self.tag = Tag(group_or_tag, element_or_vr)
            self.vr = vr_or_value
            self.value = value
        
        self._raw_tag = None
        self._raw_vr = None
        self._raw_length = None
        self._raw_value = None
    
    @classmethod
    def raw(cls, tag: Union[int, Tuple[int, int], bytes],
            vr: Union[str, bytes],
            value: bytes,
            length: int = None) -> 'Element':
        """Create element with full byte control."""
        # Parse tag
        if isinstance(tag, bytes):
            t = Tag(tag)
            raw_tag = tag
        else:
            t = Tag(tag) if not isinstance(tag, Tag) else tag
            raw_tag = None
        
        # Parse VR
        if isinstance(vr, bytes):
            vr_str = vr.decode('ascii', errors='replace')[:2]
            raw_vr = vr
        else:
            vr_str = str(vr)[:2]
            raw_vr = None
        
        elem = cls(t.group, t.element, vr_str, value)
        elem._raw_tag = raw_tag
        elem._raw_vr = raw_vr
        elem._raw_length = length
        elem._raw_value = value if isinstance(value, bytes) else None
        
        return elem
    
    @classmethod
    def from_pydicom(cls, elem) -> 'Element':
        """Create from pydicom DataElement."""
        return cls(elem.tag.group, elem.tag.element, elem.VR, elem.value)
    
    @property
    def keyword(self) -> str:
        return self.tag.keyword
    
    def clone(self) -> 'Element':
        """Create a copy."""
        return Element(self)
    
    def with_vr(self, vr: str) -> 'Element':
        """Return copy with different VR."""
        e = self.clone()
        e.vr = vr
        return e
    
    def with_value(self, value: Any) -> 'Element':
        """Return copy with different value."""
        e = self.clone()
        e.value = value
        e._raw_value = None
        return e
    
    def with_length(self, length: int) -> 'Element':
        """Return copy with overridden length."""
        e = self.clone()
        e._raw_length = length
        return e
    
    # Binary VRs whose values are packed numbers rather than ASCII text
    # (PS3.5 Table 6.2-1). AT is a pair of 16-bit halves — a tag — not a
    # single scalar, so it is handled separately below.
    _NUMERIC_FMT = {
        'SS': 'h', 'US': 'H', 'SL': 'i', 'UL': 'I',
        'SV': 'q', 'UV': 'Q', 'FL': 'f', 'FD': 'd',
    }

    def _encode_scalar(self, value, little_endian: bool) -> bytes:
        """Encode one numeric value per the element's VR."""
        endian = '<' if little_endian else '>'
        vr_upper = self.vr.upper()
        if vr_upper == 'AT':
            # Attribute Tag: two consecutive 16-bit unsigned values, group then
            # element (PS3.5 §6.2). Encoding it as its decimal string would
            # produce ASCII digits and the wrong length.
            if isinstance(value, Tag):
                group, element = value.group, value.element
            elif isinstance(value, tuple):
                group, element = value
            else:
                group, element = (int(value) >> 16) & 0xFFFF, int(value) & 0xFFFF
            return struct.pack(endian + 'HH', group, element)
        if vr_upper in self._NUMERIC_FMT:
            return struct.pack(endian + self._NUMERIC_FMT[vr_upper], value)
        return str(value).encode('ascii', errors='replace')

    def _encode_value(self, implicit_vr: bool = False,
                      little_endian: bool = True) -> bytes:
        """Encode value to bytes."""
        if self._raw_value is not None:
            return self._raw_value

        if isinstance(self.value, bytes):
            return self.value
        elif isinstance(self.value, str):
            return self.value.encode('ascii', errors='replace')
        elif isinstance(self.value, (int, float, Tag)):
            return self._encode_scalar(self.value, little_endian)
        elif self.vr.upper() == 'AT' and isinstance(self.value, tuple):
            # A tuple on AT is one (group, element) tag, matching both Tag()
            # and pydicom. A *list* on AT is still several tags.
            return self._encode_scalar(self.value, little_endian)
        elif isinstance(self.value, (list, tuple, MultiValue)):
            # Multi-valued element. Binary VRs concatenate their packed values;
            # text VRs join with the backslash delimiter (PS3.5 §6.4). Without
            # this a list fell through to str(), emitting a Python repr like
            # "[16, 0, 16]" as the value.
            if self.vr.upper() in self._NUMERIC_FMT or self.vr.upper() == 'AT':
                return b''.join(self._encode_scalar(v, little_endian)
                                for v in self.value)
            return '\\'.join(str(v) for v in self.value).encode(
                'ascii', errors='replace')
        elif self.value is None:
            return b''
        elif isinstance(self.value, Sequence):
            return self.value.encode(
                implicit_vr=implicit_vr, little_endian=little_endian)
        elif isinstance(self.value, PersonName):
            return self.value.encode()
        elif hasattr(self.value, 'encode'):
            # EncapsulatedPixelData or another byte-producing value
            return self.value.encode(little_endian=little_endian)
        else:
            return str(self.value).encode('ascii', errors='replace')
    
    def encode(self, implicit_vr: bool = False, little_endian: bool = True) -> bytes:
        """Encode element to bytes."""
        bio = BytesIO()
        
        # Tag
        if self._raw_tag:
            bio.write(self._raw_tag[:4])
        else:
            bio.write(self.tag.encode(little_endian))
        
        # Value bytes
        val_bytes = self._encode_value(implicit_vr, little_endian)

        # Pad to even length (unless raw length override)
        if self._raw_length is None:
            val_bytes = pad_to_even(val_bytes, self.vr)

        # Length
        if self._raw_length is not None:
            length = self._raw_length
        elif isinstance(self.value, Sequence) and self.value.undefined_length:
            length = 0xFFFFFFFF
        else:
            length = len(val_bytes)

        # Long form only for genuine long VRs or a raw-length override that
        # overflows 16 bits; a natural value over 64 KiB keeps the short header
        # so its 2-byte length truncates (preserving length-mismatch payloads).
        long_form = (VR.uses_long_length(self.vr)
                     or (self._raw_length is not None and self._raw_length > 0xFFFF))
        bio.write(encode_vr_length(self.vr, length, implicit_vr, little_endian,
                                   raw_vr=self._raw_vr, long_form=long_form))
        bio.write(val_bytes)
        return bio.getvalue()
    
    def __bytes__(self) -> bytes:
        return self.encode()
    
    def __repr__(self) -> str:
        kw = self.keyword
        tag_str = repr(self.tag)
        if kw:
            tag_str += f' {kw}'
        
        val_repr = repr(self.value)
        if len(val_repr) > 50:
            val_repr = val_repr[:47] + '...'
        
        return f'Element {tag_str} {self.vr}: {val_repr}'
    
    def hexdump(self) -> str:
        return hexdump(bytes(self))


# =============================================================================
# Dataset Class
# =============================================================================

class Dataset:
    """
    DICOM Dataset with Scapy-like chaining.
    
    Usage:
        ds = (Dataset()
            / Element(0x0010, 0x0010, 'PN', 'Doe^John')
            / Element(0x0010, 0x0020, 'LO', '12345')
        )
        
        ds[0x0010, 0x0010].value = 'New^Name'
        raw = bytes(ds)
    """
    
    def __init__(self, elements: List[Element] = None):
        self._elements: Dict[int, Element] = {}
        self._order: List[int] = []
        self._raw_list: Optional[List[Element]] = None

        if elements:
            for e in elements:
                self._add(e)
    
    def _add(self, elem: Element) -> None:
        tag_int = elem.tag.as_int
        self._elements[tag_int] = elem
        if tag_int not in self._order:
            self._order.append(tag_int)

    def _force_append(self, elem: Element) -> None:
        """Append element without dedup — for crafting malformed datasets.

        Switching to raw mode carries the elements added so far across, in the
        order they were added. ``encode`` returns ``_raw_list`` alone once it
        exists, so seeding it empty silently dropped everything built with
        ``/`` beforehand — a dataset meant to carry a malformed element inside
        a plausible object shipped as the malformed element and nothing else,
        and a receiver rejected it long before reaching the behaviour under
        test.
        """
        if self._raw_list is None:
            self._raw_list = [self._elements[tag] for tag in self._order]
        self._raw_list.append(elem)

    def __truediv__(self, other: Element) -> 'Dataset':
        """Scapy-like chaining: ds / element."""
        self._add(other)
        return self
    
    def add(self, group_or_tag, element_or_vr=None, vr_or_value=None, value=None) -> 'Dataset':
        """Add element with flexible arguments."""
        self._add(Element(group_or_tag, element_or_vr, vr_or_value, value))
        return self
    
    def add_raw(self, **kwargs) -> 'Dataset':
        """Add raw element."""
        self._add(Element.raw(**kwargs))
        return self
    
    def __getitem__(self, key) -> Optional[Element]:
        if isinstance(key, str):
            # Keyword lookup
            try:
                from pydicom.datadict import tag_for_keyword
                tag = tag_for_keyword(key)
                if tag is not None:
                    return self._elements.get(int(tag))
            except ImportError:
                pass
            raise KeyError(f"Unknown keyword: {key}")
        
        tag = Tag(key)
        return self._elements.get(tag.as_int)
    
    def __setitem__(self, key, elem: Element) -> None:
        tag = Tag(key)
        self._elements[tag.as_int] = elem
        if tag.as_int not in self._order:
            self._order.append(tag.as_int) # <--- FIXED
    
    def __delitem__(self, key) -> None:
        tag = Tag(key)
        if tag.as_int in self._elements:  
            del self._elements[tag.as_int]
            self._order.remove(tag.as_int)
    
    def __contains__(self, key) -> bool:
        tag = Tag(key)
        return tag.as_int in self._elements # <--- FIXED
    
    def __iter__(self) -> Iterator[Element]:
        for tag_int in self._order:
            yield self._elements[tag_int]
    
    def __len__(self) -> int:
        return len(self._elements)
    
    def get(self, key, default=None) -> Optional[Element]:
        try:
            return self[key]
        except (KeyError, TypeError):
            return default
    
    def tags(self) -> List[Tag]:
        """Return all tags in order."""
        return [Tag(t) for t in self._order]
    
    def encode(self, implicit_vr: bool = False, little_endian: bool = True,
               sort_tags: bool = False) -> bytes:
        """Encode dataset to bytes."""
        bio = BytesIO()

        if self._raw_list is not None:
            for elem in self._raw_list:
                bio.write(elem.encode(implicit_vr, little_endian))
            return bio.getvalue()

        order = sorted(self._order) if sort_tags else self._order
        for tag_int in order:
            bio.write(self._elements[tag_int].encode(implicit_vr, little_endian))

        return bio.getvalue()
    
    def __bytes__(self) -> bytes:
        return self.encode()
    
    @classmethod
    def from_pydicom(cls, ds, recursive: bool = True) -> 'Dataset':
        """Convert pydicom Dataset to our Dataset."""
        result = cls()
        for elem in ds:
            if elem.VR == 'SQ' and recursive:
                # Handle sequence
                seq = Sequence()
                seq.undefined_length = bool(elem.is_undefined_length)
                for item in elem.value:
                    seq.items.append(cls.from_pydicom(item, recursive))
                result._add(Element(elem.tag.group, elem.tag.element, 'SQ', seq))
            else:
                result._add(Element.from_pydicom(elem))
        return result
    
    def show(self) -> None:
        """Print dataset contents."""
        for elem in self:
            print(repr(elem))
    
    def hexdump(self) -> str:
        return hexdump(bytes(self))
    
    def diff(self, other: 'Dataset') -> List[str]:
        """Compare with another dataset."""
        diffs = []
        all_tags = set(self._order) | set(other._order)
        
        for tag_int in sorted(all_tags):
            if tag_int not in self._elements:
                diffs.append(f"+ {other._elements[tag_int]}")
            elif tag_int not in other._elements:
                diffs.append(f"- {self._elements[tag_int]}")
            elif bytes(self._elements[tag_int]) != bytes(other._elements[tag_int]):
                diffs.append(f"~ {self._elements[tag_int]} -> {other._elements[tag_int]}")
        
        return diffs

# =============================================================================
# Sequence Classes
# =============================================================================

class Sequence:
    """DICOM Sequence (SQ) value."""
    
    ITEM_TAG = b'\xFE\xFF\x00\xE0'
    ITEM_DELIM_TAG = b'\xFE\xFF\x0D\xE0'
    SEQ_DELIM_TAG = b'\xFE\xFF\xDD\xE0'
    
    def __init__(self, items: List[Dataset] = None):
        self.items = items or []
        self.undefined_length = True
    
    def __truediv__(self, other: Dataset) -> 'Sequence':
        """Allow chaining: seq / dataset."""
        self.items.append(other)
        return self
    
    def encode(self, implicit_vr: bool = False, little_endian: bool = True) -> bytes:
        bio = BytesIO()
        
        for item in self.items:
            # Item tag
            bio.write(self.ITEM_TAG if little_endian else b'\xFF\xFE\xE0\x00')
            
            # Item data
            item_bytes = item.encode(implicit_vr, little_endian)
            
            if self.undefined_length:
                # Undefined length
                bio.write(b'\xFF\xFF\xFF\xFF')
                bio.write(item_bytes)
                # Item delimitation
                bio.write(self.ITEM_DELIM_TAG if little_endian else b'\xFF\xFE\xE0\x0D')
                bio.write(b'\x00\x00\x00\x00')
            else:
                # Explicit length
                fmt = '<I' if little_endian else '>I'
                bio.write(struct.pack(fmt, len(item_bytes)))
                bio.write(item_bytes)
        
        if self.undefined_length:
            # Sequence delimitation
            bio.write(self.SEQ_DELIM_TAG if little_endian else b'\xFF\xFE\xDD\xE0')
            bio.write(b'\x00\x00\x00\x00')
        
        return bio.getvalue()


# =============================================================================
# Utilities
# =============================================================================

def hexdump(data: bytes, width: int = 16) -> str:
    """Format bytes as hex dump."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hex_part = ' '.join(f'{b:02x}' for b in chunk)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{i:08x}  {hex_part:<{width*3}}  {ascii_part}')
    return '\n'.join(lines)
