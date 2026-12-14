# SPDX-License-Identifier: GPL-2.0-only
"""Differential oracles for correct and intentionally invalid representations."""

import struct

import pytest
from scapy.compat import raw

from c_scare.element import Dataset, Element, Sequence
from c_scare.file import (
    minimal_dataset, part10_file, secondary_capture_carrier,
    standard_file_meta,
)
from c_scare.hostile import build_pdu
from dicom_oracles import (
    RepresentationError, decode_dimse, decode_pdu, next_dul_state,
    parse_dataset, parse_file,
)
from c_scare.scapy_dicom import C_ECHO_RQ, C_STORE_RQ, raw_associate_rq


def _dataset():
    item = Dataset() / Element(0x0008, 0x0100, 'SH', 'CODE1')
    return (Dataset()
            / Element(0x0008, 0x0016, 'UI', '1.2.840.10008.5.1.4.1.1.7')
            / Element(0x0008, 0x0018, 'UI', '1.2.3.4.5')
            / Element(0x0008, 0x2218, 'SQ', Sequence([item]))
            / Element(0x0010, 0x0010, 'PN', 'Doe^John'))


@pytest.mark.parametrize('implicit', [True, False], ids=['implicit', 'explicit'])
def test_pydicom_accepts_valid_nested_dataset(implicit):
    syntax = '1.2.840.10008.1.2' if implicit else '1.2.840.10008.1.2.1'
    parsed = parse_dataset(
        _dataset().encode(implicit_vr=implicit), syntax)
    assert parsed[0x00082218].value[0].CodeValue == 'CODE1'


def test_raw_length_overrun_is_rejected_before_pydicom_normalizes_it():
    payload = Element.raw(
        tag=0x00100010, vr='PN', value=b'A', length=100).encode()
    with pytest.raises(RepresentationError) as raised:
        parse_dataset(payload)
    assert raised.value.code == 'dataset.structure'


def test_part6_dictionary_rejects_wrong_explicit_vr():
    payload = Element(0x0010, 0x0010, 'LO', 'Doe^John').encode()
    with pytest.raises(RepresentationError) as raised:
        parse_dataset(payload)
    assert raised.value.code == 'dataset.vr'


def test_pydicom_accepts_complete_part10_carrier():
    parsed = parse_file(secondary_capture_carrier())
    assert parsed.SOPClassUID == '1.2.840.10008.5.1.4.1.1.7'


def test_part10_group_length_lie_is_preserved_and_detected():
    payload = part10_file(
        standard_file_meta(), minimal_dataset(), group_length=0)
    with pytest.raises(RepresentationError) as raised:
        parse_file(payload)
    assert raised.value.code == 'file.group-length'


def test_pynetdicom_accepts_valid_dimse_command():
    message, primitive = decode_dimse(
        raw(C_ECHO_RQ(message_id=7)), dataset_present=False)
    assert message.__class__.__name__ == 'C_ECHO_RQ'
    assert primitive.is_valid_request


def test_dimse_group_length_lie_is_detected_before_decode():
    payload = bytearray(raw(C_ECHO_RQ()))
    payload[8:12] = struct.pack('<I', 0xFFFFFFFF)
    with pytest.raises(RepresentationError) as raised:
        decode_dimse(bytes(payload))
    assert raised.value.code == 'dimse.group-length'


def test_pynetdicom_checks_command_dataset_shape():
    with pytest.raises(RepresentationError) as raised:
        decode_dimse(raw(C_STORE_RQ()), dataset_present=False)
    assert raised.value.code == 'dimse.dataset-type'


@pytest.mark.parametrize('payload', [
    build_pdu(0x05, b'\x00' * 4),
    raw_associate_rq('STORESCP', 'C-SCARE', '1.2.840.10008.1.1'),
])
def test_pynetdicom_round_trips_valid_pdu(payload):
    assert decode_pdu(payload).encode() == payload


def test_pdu_length_lie_is_detected_before_pynetdicom_normalizes_it():
    payload = build_pdu(0x04, b'\x00' * 8, declared_length=0xFFFFFFFF)
    with pytest.raises(RepresentationError) as raised:
        decode_pdu(payload)
    assert raised.value.code == 'pdu.length'


def test_dul_state_queries_pynetdicom_table_directly():
    valid = next_dul_state('Sta6', 'Evt10')
    invalid = next_dul_state('Sta6', 'Evt6')
    assert (valid.action, valid.next_state, valid.protocol_error) == \
        ('DT-2', 'Sta6', False)
    assert (invalid.action, invalid.next_state, invalid.protocol_error) == \
        ('AA-8', 'Sta13', True)


@pytest.mark.parametrize('role,next_state', [
    ('requestor', 'Sta9'), ('acceptor', 'Sta10'),
])
def test_release_collision_uses_role_specific_backend_state(role, next_state):
    assert next_dul_state('Sta7', 'Evt12', role=role).next_state == next_state