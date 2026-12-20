# SPDX-License-Identifier: GPL-2.0-only
"""
Shared DICOM wire-encoding helpers.

Consolidates the struct.pack element-encoding families that were
previously duplicated inside ``c_scare.attacks``:

* ``CVEAttacks._dimse_ui/_dimse_us/_dimse_ul`` — implicit-VR DIMSE
  command elements (PS3.7 §9), encoded as bare tag + 4-byte length.
* ``FuzzerRegressionAttacks._ui/_cs/_lo/_pn/_us/_ob/_sq/_item`` —
  explicit-VR dataset elements (PS3.5 §7.1.2).

The text/numeric helpers delegate to :class:`c_scare.element.Element`,
the canonical encoder, so their output is byte-identical to the
struct.pack implementations they replace. The sequence/item framing
helpers keep explicit struct.pack because ``Element``/``Sequence``
only frame ``Dataset`` items, while the AFL payloads frame raw bytes.

These helpers are internal: ``c_scare.attacks`` exposes them as private
class members (``_dimse_ui`` etc.) so existing call sites stay
untouched.
"""

import struct

from .element import Element

__all__ = [
    'dimse_ui', 'dimse_us', 'dimse_ul',
    'ui', 'cs', 'lo', 'pn', 'us', 'ob', 'sq', 'item',
]


# =============================================================================
# Implicit-VR elements (DIMSE command set, PS3.7 §9)
# =============================================================================

def dimse_ui(group: int, elem: int, value: str) -> bytes:
    """Encode one implicit-VR UI element: tag + 4-byte length + value."""
    return Element(group, elem, 'UI', value).encode(implicit_vr=True)


def dimse_us(group: int, elem: int, value: int) -> bytes:
    """Encode one implicit-VR US element."""
    return Element(group, elem, 'US', value & 0xFFFF).encode(implicit_vr=True)


def dimse_ul(group: int, elem: int, value: int) -> bytes:
    """Encode one implicit-VR UL element (used for group lengths)."""
    return Element(group, elem, 'UL', value & 0xFFFFFFFF).encode(implicit_vr=True)


# =============================================================================
# Explicit-VR elements (PS3.5 §7.1.2)
# =============================================================================

def ui(group: int, elem: int, value: str) -> bytes:
    """Encode one explicit-VR UI element (null-padded to even length)."""
    return Element(group, elem, 'UI', value).encode()


def cs(group: int, elem: int, value: str) -> bytes:
    """Encode one explicit-VR CS element (space-padded to even length)."""
    return Element(group, elem, 'CS', value).encode()


def lo(group: int, elem: int, value: str) -> bytes:
    """Encode one explicit-VR LO element (space-padded to even length)."""
    return Element(group, elem, 'LO', value).encode()


def pn(group: int, elem: int, value: str) -> bytes:
    """Encode one explicit-VR PN element (space-padded to even length)."""
    return Element(group, elem, 'PN', value).encode()


def us(group: int, elem: int, value: int) -> bytes:
    """Encode one explicit-VR US element."""
    return Element(group, elem, 'US', value & 0xFFFF).encode()


def ob(group: int, elem: int, value: bytes) -> bytes:
    """Encode one explicit-VR OB element (long-length form, null-padded)."""
    # Element only special-cases ``bytes``; normalise other buffer types so a
    # bytearray does not fall through to str(value) and encode its repr.
    return Element(group, elem, 'OB', bytes(value)).encode()


def sq(group: int, elem: int, items: bytes) -> bytes:
    """Encode an undefined-length SQ element around pre-framed item bytes.

    ``items`` is expected to be the concatenation of :func:`item`-framed
    bodies, so the sequence delimiter closes the framing here.
    """
    return struct.pack('<HH2sHI', group, elem, b'SQ', 0, 0xFFFFFFFF) + items + \
        struct.pack('<HHI', 0xFFFE, 0xE0DD, 0)


def item(body: bytes) -> bytes:
    """Frame pre-encoded item bytes with an undefined-length item delimiter."""
    return struct.pack('<HHI', 0xFFFE, 0xE000, 0xFFFFFFFF) + body + \
        struct.pack('<HHI', 0xFFFE, 0xE00D, 0)
