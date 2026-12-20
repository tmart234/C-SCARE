# SPDX-License-Identifier: GPL-2.0-only
from ._common import *

# =============================================================================
# Shared helpers for the storescp-filename injection catalogs
# (CommandInjectionAttacks / PathTraversalAttacks operate on the same small,
#  storable image object and the same ``(id, value, note)`` payload tables.)
# =============================================================================

def _injection_base_dataset() -> Dataset:
    """A small, storable image object carrying placeholder identifiers."""
    ds = Dataset()
    ds = ds / Element(0x0008, 0x0016, 'UI', SECONDARY_CAPTURE_SOP_CLASS_UID)
    ds = ds / Element(0x0008, 0x0018, 'UI', DEFAULT_SOP_INSTANCE_UID)      # SOP Instance UID
    ds = ds / Element(0x0008, 0x0060, 'CS', 'OT')             # Modality
    ds = ds / Element(0x0010, 0x0010, 'PN', 'Doe^John')       # Patient Name
    ds = ds / Element(0x0010, 0x0020, 'LO', '12345')          # Patient ID
    ds = ds / Element(0x0020, 0x000D, 'UI', '1.2.3.4.5.1')    # Study Instance UID
    ds = ds / Element(0x0020, 0x000E, 'UI', '1.2.3.4.5.2')    # Series Instance UID
    return ds


def _payload_lookup(payloads, payload_id: str, kind: str) -> Tuple[str, str]:
    """Return ``(value, description)`` for ``payload_id`` from an ``(id, value,
    note)`` table, raising a ``kind``-labelled error when it is unknown."""
    for pid, value, note in payloads:
        if pid == payload_id:
            return value, note
    raise ValueError(f'unknown {kind} id: {payload_id!r}')
