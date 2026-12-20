# SPDX-License-Identifier: GPL-2.0-only
from ._common import *

# =============================================================================
# Negotiation Attacks - A-ASSOCIATE user-information sub-item abuse (PS3.7 D.3)
# =============================================================================

# User Information sub-item types, PS3.7 Annex D.3.3.
_ITEM_MAX_LENGTH = 0x51
_ITEM_IMPLEMENTATION_CLASS_UID = 0x52
_ITEM_ASYNC_OPERATIONS_WINDOW = 0x53
_ITEM_ROLE_SELECTION = 0x54
_ITEM_IMPLEMENTATION_VERSION = 0x55
_ITEM_SOP_EXTENDED_NEGOTIATION = 0x56
_ITEM_SOP_COMMON_EXTENDED_NEGOTIATION = 0x57
_ITEM_USER_IDENTITY_RQ = 0x58

# User Identity types, PS3.7 D.3.3.7.1. Types 3-5 hand attacker-controlled
# bytes to a ticket, XML, or JWT parser respectively - parsers that sit in
# front of authentication and are rarely reached by conformance testing.
USER_IDENTITY_USERNAME = 1
USER_IDENTITY_USERNAME_PASSCODE = 2
USER_IDENTITY_KERBEROS = 3
USER_IDENTITY_SAML = 4
USER_IDENTITY_JWT = 5


def _user_identity_bytes(identity_type: int,
                         primary: bytes,
                         secondary: bytes = b'',
                         positive_response: int = 1,
                         declared_primary_len: Optional[int] = None,
                         declared_secondary_len: Optional[int] = None) -> bytes:
    """Build a User Identity Negotiation sub-item (PS3.7 D.3.3.7).

    ``declared_*_len`` override the length prefixes without changing the bytes
    that follow, which is how a length-versus-content disagreement is
    expressed on the wire.
    """
    primary_len = len(primary) if declared_primary_len is None else declared_primary_len
    secondary_len = len(secondary) if declared_secondary_len is None else declared_secondary_len
    body = struct.pack('!BB', identity_type & 0xFF, positive_response & 0xFF)
    body += struct.pack('!H', primary_len & 0xFFFF) + primary
    body += struct.pack('!H', secondary_len & 0xFFFF) + secondary
    return raw_item(_ITEM_USER_IDENTITY_RQ, body)


def _baseline_user_info(extra: bytes) -> bytes:
    """User Information carrying the mandatory items plus ``extra``.

    Keeping Maximum Length and Implementation Class UID valid isolates the
    sub-item under test: a rejection then means the target rejected *that*
    item, not an otherwise unusable association request.
    """
    payload = raw_item(_ITEM_MAX_LENGTH, struct.pack('!I', 16384))
    payload += raw_item(_ITEM_IMPLEMENTATION_CLASS_UID,
                           IMPLEMENTATION_CLASS_UID.encode('ascii'))
    return payload + extra


def _negotiation_rq(extra_user_info: bytes,
                    abstract_syntax: str = CT_IMAGE_STORAGE_SOP_CLASS_UID) -> bytes:
    return raw_associate_rq(
        'STORESCP', 'C-SCARE-FZ', abstract_syntax,
        user_info_payload=_baseline_user_info(extra_user_info))


def _negotiation_metadata(scope: str, item_type: int, **extra) -> Dict[str, Any]:
    metadata = {
        'coverage_scope': scope,
        'user_information_item_type': f'0x{item_type:02X}',
        'target_role': 'scp-server',
        'delivery': 'raw-pdu',
        'reference': 'PS3.7 Annex D.3.3',
    }
    metadata.update(extra)
    return metadata
