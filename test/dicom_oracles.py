# SPDX-License-Identifier: GPL-2.0-only
"""Reference-library oracles for C-SCARE's hand-built representations.

pydicom owns Data Set and Part 10 parsing, dicom-validator owns IOD
validation, and pynetdicom owns DIMSE, PDU, and DUL state semantics. The small
raw checks here cover byte facts those libraries intentionally normalize or
ignore.
"""

import struct
from dataclasses import dataclass
from functools import lru_cache
from io import BytesIO
from typing import Optional

import pydicom
from pydicom import config
from pydicom.datadict import dictionary_has_tag, dictionary_VR
from pydicom.dataset import validate_file_meta
from pydicom.filereader import read_dataset
from pydicom.uid import UID

from c_scare.carrier import scan_dataset, split_part10

__all__ = [
    'RepresentationError', 'DULStep', 'parse_dataset', 'parse_file',
    'validate_iod', 'decode_dimse', 'decode_pdu', 'next_dul_state',
]


class RepresentationError(ValueError):
    """A representation violated the reference oracle at ``code``."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f'{code}: {message}')


@dataclass(frozen=True)
class DULStep:
    action: str
    next_state: str
    protocol_error: bool


def _element_stream(payload: bytes, implicit_vr: bool,
                    little_endian: bool, prefix: str):
    elements, consumed = scan_dataset(payload, implicit_vr, little_endian)
    if consumed != len(payload):
        raise RepresentationError(
            f'{prefix}.structure',
            f'{len(payload) - consumed} byte(s) could not be consumed')
    tags = [element.tag for element in elements]
    if tags != sorted(tags):
        raise RepresentationError(
            f'{prefix}.order', 'elements are not in increasing tag order')
    if len(tags) != len(set(tags)):
        raise RepresentationError(f'{prefix}.duplicate', 'duplicate tag')
    if any(element.declared_length != 0xFFFFFFFF
           and element.declared_length % 2 for element in elements):
        raise RepresentationError(f'{prefix}.length', 'odd Value Length')
    return elements


def parse_dataset(payload: bytes,
                  transfer_syntax_uid: str = '1.2.840.10008.1.2.1'):
    """Return pydicom's strict parse of an exact Data Set byte stream."""
    syntax = UID(transfer_syntax_uid)
    if not syntax.is_transfer_syntax:
        raise RepresentationError(
            'dataset.transfer-syntax', f'{transfer_syntax_uid!r} is not valid')
    if syntax.is_deflated:
        raise RepresentationError(
            'dataset.transfer-syntax',
            'validate deflated Data Sets through their Part 10 wrapper')

    implicit_vr = syntax.is_implicit_VR
    little_endian = syntax.is_little_endian
    _element_stream(payload, implicit_vr, little_endian, 'dataset')
    try:
        with config.strict_reading():
            dataset = read_dataset(
                BytesIO(payload), is_implicit_VR=implicit_vr,
                is_little_endian=little_endian, bytelength=len(payload))
            elements = list(dataset.iterall())
    except Exception as exc:
        raise RepresentationError('dataset.parse', str(exc)) from exc

    for element in elements:
        tag = int(element.tag)
        if not element.tag.is_private and dictionary_has_tag(tag):
            allowed = dictionary_VR(tag).split(' or ')
            if str(element.VR) not in allowed:
                raise RepresentationError(
                    'dataset.vr',
                    f'{element.tag} uses {element.VR}; expected {" or ".join(allowed)}')
    return dataset


def parse_file(payload: bytes):
    """Return pydicom's strict parse of an exact PS3.10 file."""
    if len(payload) < 132 or payload[128:132] != b'DICM':
        raise RepresentationError(
            'file.prefix', 'expected a 128-byte preamble followed by DICM')
    _preamble, file_meta, dataset_bytes, meta_elements = split_part10(payload)
    if not meta_elements:
        raise RepresentationError('file.meta', 'File Meta Information is missing')
    tags = [element.tag for element in meta_elements]
    if tags != sorted(tags) or len(tags) != len(set(tags)):
        raise RepresentationError(
            'file.meta-order', 'File Meta tags are out of order or duplicated')
    first = meta_elements[0]
    if first.tag != 0x00020000 or first.vr != b'UL' \
            or first.declared_length != 4:
        raise RepresentationError(
            'file.group-length', '(0002,0000) UL must be first')
    declared = struct.unpack('<I', file_meta[first.value_start:first.end])[0]
    if declared != len(file_meta) - first.end:
        raise RepresentationError(
            'file.group-length',
            f'declared {declared}, actual {len(file_meta) - first.end}')

    try:
        with config.strict_reading():
            dataset = pydicom.dcmread(BytesIO(payload), force=False)
            list(dataset.iterall())
        validate_file_meta(dataset.file_meta, enforce_standard=True)
    except Exception as exc:
        raise RepresentationError('file.parse', str(exc)) from exc

    syntax = str(dataset.file_meta.TransferSyntaxUID)
    if dataset_bytes and not UID(syntax).is_deflated:
        parse_dataset(dataset_bytes, syntax)
    for meta_keyword, dataset_keyword in (
            ('MediaStorageSOPClassUID', 'SOPClassUID'),
            ('MediaStorageSOPInstanceUID', 'SOPInstanceUID')):
        if hasattr(dataset, dataset_keyword) and \
                str(getattr(dataset.file_meta, meta_keyword)) != \
                str(getattr(dataset, dataset_keyword)):
            raise RepresentationError(
                'file.sop-mismatch',
                f'{meta_keyword} disagrees with {dataset_keyword}')
    return dataset


class _SilentIODHandler:
    def handle_validation_start(self, result) -> None:
        pass

    def handle_validation_result(self, result) -> None:
        pass


@lru_cache(maxsize=8)
def _dicom_info(edition: str, standard_path: Optional[str]):
    from dicom_validator.spec_reader.edition_reader import EditionReader
    return EditionReader(standard_path).dicom_info_for_edition(edition)


def validate_iod(dataset, *, edition: str = 'current',
                 standard_path: Optional[str] = None, dicom_info=None):
    """Return dicom-validator's native Parts 3/4/6 ``ValidationResult``."""
    try:
        from dicom_validator.validator.iod_validator import IODValidator
    except ImportError as exc:
        raise RuntimeError(
            'install the test extra: pip install -e ".[test]"') from exc
    info = dicom_info or _dicom_info(edition, standard_path)
    return IODValidator(
        dataset, info, error_handler=_SilentIODHandler()).validate()


def decode_dimse(payload: bytes, *, dataset_present: Optional[bool] = None):
    """Return pynetdicom's DIMSE message and primitive for a Command Set."""
    elements = _element_stream(payload, True, True, 'dimse')
    if not elements or elements[0].tag != 0x00000000 \
            or elements[0].declared_length != 4:
        raise RepresentationError(
            'dimse.group-length', '(0000,0000) UL must be first')
    declared = struct.unpack('<I', payload[8:12])[0]
    if declared != len(payload) - elements[0].end:
        raise RepresentationError(
            'dimse.group-length',
            f'declared {declared}, actual {len(payload) - elements[0].end}')

    try:
        from pynetdicom.dimse_messages import DIMSEMessage
        from pynetdicom.pdu_primitives import P_DATA

        primitive_data = P_DATA()
        primitive_data.presentation_data_value_list = [[1, b'\x03' + payload]]
        message = DIMSEMessage()
        with config.strict_reading():
            message.decode_msg(primitive_data)
            primitive = message.message_to_primitive()
    except Exception as exc:
        raise RepresentationError('dimse.decode', str(exc)) from exc

    request = message.__class__.__name__.endswith('_RQ')
    valid = primitive.is_valid_request if request else primitive.is_valid_response
    if not valid:
        raise RepresentationError(
            'dimse.required', 'pynetdicom reports missing required fields')
    declares_dataset = int(message.command_set.CommandDataSetType) != 0x0101
    if dataset_present is not None and declares_dataset != dataset_present:
        raise RepresentationError(
            'dimse.dataset-type',
            'Command Data Set Type disagrees with the supplied message shape')
    return message, primitive


def decode_pdu(payload: bytes):
    """Return pynetdicom's decoded PDU after exact canonical round-trip."""
    if len(payload) < 6:
        raise RepresentationError('pdu.header', 'header is shorter than six bytes')
    pdu_type, reserved, declared = struct.unpack('!BBI', payload[:6])
    if reserved:
        raise RepresentationError('pdu.reserved', 'reserved byte is non-zero')
    if declared != len(payload) - 6:
        raise RepresentationError(
            'pdu.length', f'declared {declared}, actual {len(payload) - 6}')
    try:
        from pynetdicom import pdu

        pdu_class = next(
            cls for cls, value in pdu.PDU_TYPES.items() if value == pdu_type)
        decoded = pdu_class()
        decoded.decode(payload)
        decoded.to_primitive()
        if decoded.encode() != payload:
            raise RepresentationError(
                'pdu.canonical', 'pynetdicom normalizes the encoded PDU')
        if pdu_type == 0x04 and any(
                not item.presentation_context_id
                or item.presentation_context_id % 2 == 0
                for item in decoded.presentation_data_value_items):
            raise RepresentationError(
                'pdu.context-id', 'PDV context IDs must be odd and non-zero')
    except RepresentationError:
        raise
    except Exception as exc:
        raise RepresentationError('pdu.decode', str(exc)) from exc
    return decoded


def next_dul_state(state: str, event: str, *, role: str = 'requestor',
                   association_request_valid: bool = True) -> DULStep:
    """Query pynetdicom's PS3.8 Table 9-10 model from any state/event."""
    if role not in ('requestor', 'acceptor'):
        raise RepresentationError(
            'state.role', f'unknown association role {role!r}')
    try:
        from pynetdicom import fsm
        action = fsm.TRANSITION_TABLE[(event, state)]
        target = fsm.ACTIONS[action][2]
    except (ImportError, KeyError) as exc:
        raise RepresentationError(
            'state.event', f'{event} has no transition from {state}') from exc
    if action == 'AE-6':
        next_state = target[0] if association_request_valid else target[1]
    elif action == 'AR-8':
        next_state = target[0] if role == 'requestor' else target[1]
    else:
        next_state = target
    protocol_error = action in ('AA-7', 'AA-8') or \
        (action == 'AA-1' and event != 'Evt15')
    return DULStep(action, next_state, protocol_error)