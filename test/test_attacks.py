# SPDX-License-Identifier: GPL-2.0-only
"""Tests for attack catalog payload coverage and routing metadata."""

import argparse
import hashlib

import pytest

from c_scare.attacks import (
    CVEAttacks,
    FileSetAttacks,
    FuzzerRegressionAttacks,
    DimseNAttacks,
    NegotiationAttacks,
    PathTraversalAttacks,
    ProtocolAttacks,
    StorageSCPAbuseAttacks,
)
from c_scare.fileset import FileSetMutation
from c_scare.scapy_dicom import (
    IMPLEMENTATION_CLASS_UID,
    STORAGE_COMMITMENT_SOP_INSTANCE_UID,
)
from c_scare.runner import _delivery_kind

ADVISORY = 'ICSMA-26-181-01'
EXPECTED_ICSMA_CVES = {
    'CVE-2026-50003',
    'CVE-2026-50254',
    'CVE-2026-35505',
    'CVE-2026-52868',
    'CVE-2026-44628',
}
EXPECTED_VERIFIED_20260728_FUZZER_REGRESSION_SHA256 = {
    'efa071ac8900db2a100c66dfefcc56609fc2ef6545e77432af4bb515b359ac9a',
    '452b0fdbef009cf3d7e4ce8e70582df01e7db7aa049176040a1a20fb0368e9c2',
    '2130c50f20b320f4d01289c382701e4a03f2d733069c0dd74491a91b018001a1',
    '7b021129131ea404abe692088f8dc06b630535f362b7eebb3bebde689643a8b1',
    '10fff267581c000f0298b44a5e9ed165f13ad2cecc5c8e5c5752942011f79da7',
    '34bec8e0ebb05c05c59c760ff49266c3b9affbcee1c39ac21d8dc7e24dfe4189',
    '75dcb677c28cc69fa9d8d810d93cd2763b5ebf2460dda24531581ce5dd664d3e',
    '6c5e9aa20df546264665e9ffae2fd70d6341792997067907efcbb080cb5cab43',
    'b918860f3579b828a2fcadc4acc46e6447a1b19b0f773d0f14321af1c000036f',
    'fa3fbd02512532c53dffce5da6491a5fcda0766d2da0d494dbae6ced6398b2b3',
    'd40f59f04a950c892aef4a2e683e3e43b266f3f75564c0c087f72bb0c30cbd8a',
    'd176a1751d83245dffbb1111bac62af507502632da247d3ef980041d330d0342',
    '6b0b6147e660c702c8e9719ade60c87d8ebdc3d6d5dae2851acfda333baee4d8',
}


def _args(delivery='auto'):
    return argparse.Namespace(delivery=delivery)


def _advisory_cases():
    return [r for r in CVEAttacks.all()
            if r.metadata.get('advisory') == ADVISORY]


def test_fileset_attack_catalog_covers_every_media_mutation():
    cases = list(FileSetAttacks.all())

    assert len(cases) == 45
    assert len({case.name for case in cases}) == len(cases)
    assert {case.mutation for case in cases} == set(FileSetMutation)
    assert all(case.name.startswith('fileset_') for case in cases)
    assert all(case.expected_issue.startswith(('fileset.', 'profile.'))
               for case in cases)


def test_icsma_26_181_01_cves_are_in_catalog():
    cases = _advisory_cases()
    assert {r.cve for r in cases} == EXPECTED_ICSMA_CVES
    assert all(r.metadata['coverage_mode'] == 'both' for r in cases)
    assert all(r.payload for r in cases)
    for result in cases:
        assert result.metadata['blackbox_driver']
        assert result.metadata['greybox_driver']
        assert result.metadata['target']
        assert result.metadata['cwe'].startswith('CWE-')


def test_icsma_delivery_modes_are_explicit():
    for cve in ('CVE-2026-50254', 'CVE-2026-35505'):
        [result] = [r for r in _advisory_cases() if r.cve == cve]
        assert result.payload[:1] == b'\x01'
        assert result.metadata['expected_monitor'] == 'memory-growth-or-lsan'
        assert _delivery_kind(_args(), result) == 'pdu'

    worklist = [r for r in _advisory_cases()
                if r.cve in ('CVE-2026-52868', 'CVE-2026-44628')]
    assert len(worklist) == 2
    for result in worklist:
        steps = result.metadata['steps']
        assert len(steps) == 3
        assert steps[0][:1] == b'\x01'
        assert steps[1][:1] == b'\x04'
        assert steps[2][:1] == b'\x05'
        assert 'net-dcmqrscp is not a worklist server' in \
            result.metadata['greybox_prerequisite']
        assert _delivery_kind(_args(), result) == 'sequence'

    cget_cases = [r for r in _advisory_cases() if r.cve == 'CVE-2026-50003']
    assert {r.metadata['traversal_payload'] for r in cget_cases} == {
        '../../outside-cget/c-scare-cget.dcm',
        '/tmp/c-scare-cget/escaped.dcm',
    }
    for result in cget_cases:
        assert result.metadata['target_role'] == 'scu-client'
        assert result.metadata['delivery'] == 'hostile-cget-cstore'
        assert _delivery_kind(_args(), result) == 'cstore'


def test_fuzzer_regression_covers_verified_20260728_batch():
    cases = [r for r in FuzzerRegressionAttacks.all()
             if r.metadata.get('verified_batch') ==
             'verified-fuzzing-results-20260728']
    by_hash = {hashlib.sha256(r.payload).hexdigest(): r for r in cases}

    assert set(by_hash) == EXPECTED_VERIFIED_20260728_FUZZER_REGRESSION_SHA256
    assert len(cases) == 13
    assert {'18', '38', '74', '79', '99-alt-sec01'} <= {
        r.metadata['verified_id'] for r in cases}
    for result in cases:
        payload_hash = hashlib.sha256(result.payload).hexdigest()
        assert result.category == 'fuzzer_regression'
        assert result.payload[128:132] == b'DICM'
        assert result.metadata['sha256'] == payload_hash
        assert result.metadata['size_bytes'] == len(result.payload)
        assert result.metadata['target'] in {'dcmtk-parser', 'dcmtk-pixel'}
        assert _delivery_kind(_args(), result) == 'cstore'


def test_protocol_catalog_includes_association_negotiation_edges():
    cases = {r.name: r for r in ProtocolAttacks.all()}
    assert 'duplicate_presentation_context_id' in cases
    assert 'even_presentation_context_id' in cases
    assert 'presentation_context_without_transfer_syntax' in cases
    assert 'tiny_max_pdu_length' in cases

    for result in (
        ProtocolAttacks.duplicate_presentation_context_id(),
        ProtocolAttacks.even_presentation_context_id(),
        ProtocolAttacks.presentation_context_without_transfer_syntax(),
        ProtocolAttacks.tiny_max_pdu_length(),
    ):
        assert result.category == 'protocol'
        assert result.payload[:1] == b'\x01'
        assert result.metadata['coverage_scope'].startswith('association-')

    duplicate = ProtocolAttacks.duplicate_presentation_context_id()
    even = ProtocolAttacks.even_presentation_context_id()
    no_ts = ProtocolAttacks.presentation_context_without_transfer_syntax()
    tiny = ProtocolAttacks.tiny_max_pdu_length()
    assert duplicate.payload.count(b'\x20\x00') >= 2
    assert b'\x02\x00\x00\x00' in even.payload
    assert b'\x40\x00\x00\x11' not in no_ts.payload
    assert b'\x51\x00\x00\x04\x00\x00\x00\x01' in tiny.payload


def test_protocol_cstore_seeds_are_complete_dul_streams():
    from c_scare.attacks import ProtocolSeedGenerator
    from c_scare.scapy_dicom import DICOM, P_DATA_TF

    results = list(ProtocolSeedGenerator.fuzz_cstore(count=10))

    assert len(results) == 10
    assert all(result.payload for result in results)
    assert all(result.verdict.value == 'inconclusive' for result in results)
    assert {result.metadata['mutation'] for result in results} == {
        'group_length', 'odd_length_uid', 'invalid_command',
        'invalid_priority', 'dataset_type_mismatch',
    }
    for result in results:
        steps = result.metadata['steps']
        assert [step[0] for step in steps] == [0x01, 0x04, 0x05]
        assert result.payload == b''.join(steps)
        pdvs = DICOM(steps[1])[P_DATA_TF].pdv_items
        assert len(pdvs) == 2
        assert pdvs[0].is_command == 1
        assert pdvs[1].is_command == 0


def test_storage_scp_abuse_catalog_covers_push_abuse_axes():
    cases = {r.metadata['coverage_scope']: r for r in StorageSCPAbuseAttacks.all()}
    assert set(cases) == {
        'identity-validation',
        'identity-merge-poisoning',
        'command-dataset-sop-class-mismatch',
        'command-dataset-instance-uid-mismatch',
        'storage-quota-disk-pressure',
        'private-tag-metadata-pressure',
        'cstore-command-data-set-type-mismatch',
        'cstore-missing-data-pdv',
        'cstore-invalid-priority',
        'cstore-move-originator-spoofing',
            }


def test_storage_scp_abuse_payloads_route_correctly():
    for result in StorageSCPAbuseAttacks.all():
        assert result.category == 'storage_abuse'
        assert result.metadata['sop_class_uid']
        assert result.metadata['sop_instance_uid']
        assert result.payload
        if result.metadata.get('steps'):
            assert _delivery_kind(_args(), result) == 'sequence'
        else:
            assert _delivery_kind(_args(), result) == 'cstore'


def test_storage_scp_abuse_payload_specifics():
    empty = StorageSCPAbuseAttacks.empty_required_identity_store()
    dup = StorageSCPAbuseAttacks.duplicate_patient_identity_conflict()
    sop_class = StorageSCPAbuseAttacks.command_dataset_sop_class_conflict()
    sop_instance = StorageSCPAbuseAttacks.command_dataset_instance_uid_conflict()

    assert b'\x10\x00\x10\x00' in empty.payload
    assert b'\x10\x00\x20\x00' in empty.payload
    assert dup.payload.count(b'\x10\x00\x10\x00') == 2
    assert dup.payload.count(b'\x10\x00\x20\x00') == 2
    assert b'TRUSTED-ID' in dup.payload
    assert b'INJECTED-ID' in dup.payload
    assert sop_class.metadata['command_sop_class_uid'] != \
        sop_class.metadata['dataset_sop_class_uid']
    assert sop_instance.metadata['command_sop_instance_uid'] != \
        sop_instance.metadata['dataset_sop_instance_uid']

    bulk = StorageSCPAbuseAttacks.bulkdata_disk_pressure()
    private_tags = StorageSCPAbuseAttacks.private_tag_pressure()
    assert bulk.metadata['repeat_for_detection'] == 100
    assert bulk.metadata['size'] == 256 * 1024
    assert b'X' * 64 in bulk.payload
    assert private_tags.metadata['private_tag_count'] == 128
    assert private_tags.payload.count(b'private-') == 128


def test_storage_scp_abuse_cstore_command_sequence_payloads():
    cases = {
        r.metadata['coverage_scope']: r
        for r in StorageSCPAbuseAttacks.all()
        if r.metadata.get('steps')
    }
    assert set(cases) == {
        'cstore-command-data-set-type-mismatch',
        'cstore-missing-data-pdv',
        'cstore-invalid-priority',
        'cstore-move-originator-spoofing',
    }
    for result in cases.values():
        assert len(result.metadata['steps']) == 3
        assert result.metadata['steps'][0][:1] == b'\x01'
        assert result.metadata['steps'][1][:1] == b'\x04'
        assert result.metadata['steps'][2][:1] == b'\x05'
        assert _delivery_kind(_args(), result) == 'sequence'


def test_null_byte_sop_uid_payload_preserves_attacker_extension_before_nul():
    result = PathTraversalAttacks.sop_instance_uid_traversal('null_byte')
    assert result.metadata['regression_case'] == 'null-byte-extension-bypass'
    assert result.metadata['null_byte_filename_truncation'] is True
    assert result.metadata['attacker_controlled_extension'] == '.attacker'
    assert result.metadata['traversal_payload'] == \
        '../../../../../../tmp/attacker-controlled.attacker\x00.DCM'
    assert b'../../../../../../tmp/attacker-controlled.attacker\x00.DCM' in \
        result.payload
    assert _delivery_kind(_args(), result) == 'cstore'


def test_path_traversal_source_ambiguity_variants():
    command = PathTraversalAttacks.command_sop_instance_uid_traversal('null_byte')
    dataset = PathTraversalAttacks.dataset_only_sop_instance_uid_traversal('null_byte')
    file_meta = PathTraversalAttacks.file_meta_sop_instance_uid_traversal('null_byte')

    assert command.metadata['coverage_scope'] == 'command-sop-instance-uid-only'
    assert command.metadata['target_field'] == \
        '(0000,1000) Affected SOP Instance UID'
    assert command.metadata['sop_instance_uid'] == \
        command.metadata['traversal_payload']
    assert b'attacker-controlled' not in command.payload

    assert dataset.metadata['coverage_scope'] == 'dataset-sop-instance-uid-only'
    assert dataset.metadata['sop_instance_uid'] == '1.2.3.4.5'
    assert b'attacker-controlled.attacker\x00.DCM' in dataset.payload

    assert file_meta.metadata['coverage_scope'] == 'file-meta-sop-instance-uid'
    assert file_meta.metadata['target_field'] == \
        '(0002,0003) Media Storage SOP Instance UID'
    assert b'\x02\x00\x03\x00' in file_meta.payload
    assert b'attacker-controlled.attacker\x00.DCM' in file_meta.payload
    for result in (command, dataset, file_meta):
        assert result.metadata['regression_case'] == 'null-byte-extension-bypass'
        assert result.metadata['null_byte_filename_truncation'] is True
        assert _delivery_kind(_args(), result) == 'cstore'


def test_dicom_ui_and_vm_boundary_path_traversal_variants():
    pad = PathTraversalAttacks.sop_instance_uid_traversal('ui_pad_nul')
    overlong = PathTraversalAttacks.sop_instance_uid_traversal('overlong_uid')
    first = PathTraversalAttacks.sop_instance_uid_traversal('vm_first')
    second = PathTraversalAttacks.sop_instance_uid_traversal('vm_second')

    assert pad.metadata['dicom_ui_boundary'] == 'ui_pad_nul'
    assert pad.metadata['null_byte_filename_truncation'] is True
    assert b'../../../../../../tmp/c-scare-ui-pad0\x00' in pad.payload
    assert b'../../../../../../tmp/c-scare-ui-pad0\x00 ' not in pad.payload

    assert overlong.metadata['dicom_ui_boundary'] == 'overlong_uid'
    assert overlong.metadata['overlong_uid'] is True
    assert len(overlong.metadata['traversal_payload']) > 64
    assert b'c-scare-' + (b'A' * 80) in overlong.payload

    assert first.metadata['dicom_vm_boundary'] == 'vm_first'
    assert first.metadata['vm_separator'] is True
    assert first.metadata['traversal_payload'].startswith('../../')
    assert b'../../../../../../tmp/c-scare-vm-first\\1.2.3.4.5' in first.payload

    assert second.metadata['dicom_vm_boundary'] == 'vm_second'
    assert second.metadata['vm_separator'] is True
    assert second.metadata['traversal_payload'].startswith('1.2.3.4.5\\')
    assert b'1.2.3.4.5\\../../../../../../tmp/c-scare-vm-second' in second.payload


def test_path_traversal_targets_etc_passwd():
    result = PathTraversalAttacks.sop_instance_uid_traversal('etc_passwd')
    assert result.name == 'path_traversal_sop_uid_etc_passwd'
    assert result.metadata['traversal_payload'] == '../../../../../../etc/passwd'
    assert result.metadata['sop_instance_uid'] == '../../../../../../etc/passwd'
    assert b'../../../../../../etc/passwd' in result.payload
    assert _delivery_kind(_args(), result) == 'cstore'
    assert 'path_traversal_sop_uid_etc_passwd' in {
        r.name for r in PathTraversalAttacks.all()}


def test_path_traversal_sweep_and_routing():
    cases = {r.name: r for r in PathTraversalAttacks.all()}
    assert 'path_traversal_sop_uid_posix_proof' in cases
    assert 'path_traversal_multi_field_storage_probe' in cases
    assert 'path_traversal_sop_uid_null_byte' in cases
    assert 'path_traversal_command_sop_uid_null_byte' in cases
    assert 'path_traversal_dataset_only_sop_uid_null_byte' in cases
    assert 'path_traversal_file_meta_sop_uid_null_byte' in cases
    assert 'path_traversal_sop_uid_ui_pad_nul' in cases
    assert 'path_traversal_sop_uid_overlong_uid' in cases
    assert 'path_traversal_sop_uid_vm_first' in cases
    assert 'path_traversal_sop_uid_vm_second' in cases
    assert 'path_traversal_sop_uid_windows_absolute' in cases
    assert cases['path_traversal_sop_uid_absolute'].metadata[
        'traversal_payload'] == '/tmp/c-scare-traversal'
    assert 'path_traversal_sop_uid_unc' in cases
    assert cases['path_traversal_sop_uid_null_byte'].metadata[
        'null_byte_filename_truncation'] is True
    for result in PathTraversalAttacks.all():
        assert _delivery_kind(_args(), result) == 'cstore'


def test_path_traversal_multi_field_probe_marks_every_storage_field():
    result = PathTraversalAttacks.multi_field_storage_path_probe()
    overrides = result.metadata['cstore_field_overrides']

    assert result.metadata['coverage_scope'] == 'multi-field-storage-path-proof'
    assert result.metadata['proof_canary_leaf'] == 'c-scare-traversal-proof'
    assert overrides['SOPInstanceUID'].endswith('/sop-instance')
    assert overrides['StudyInstanceUID'].endswith('/study-instance')
    assert overrides['SeriesInstanceUID'].endswith('/series-instance')
    assert overrides['PatientName'].endswith('/patient-name')
    assert b'../../../../../../tmp/c-scare-traversal-proof/sop-instance' in \
        result.payload
    assert b'../../../../../../tmp/c-scare-traversal-proof/patient-name' in \
        result.payload


# ---------------------------------------------------------------------------
# Association negotiation (PS3.7 Annex D.3.3)
# ---------------------------------------------------------------------------

class TestNegotiationAttacks:
    """The negotiation catalog must stay a set of *valid* A-ASSOCIATE-RQ PDUs.

    The point of these payloads is that the sub-item under test is the only
    thing wrong: if the enclosing PDU is malformed, a rejection proves nothing
    about the sub-item.
    """

    def _pdus(self):
        return list(NegotiationAttacks.all())

    def test_every_payload_is_a_wellformed_associate_rq(self):
        pytest.importorskip("scapy")
        from c_scare.scapy_dicom import DICOM

        for result in self._pdus():
            pkt = DICOM(result.payload)
            assert pkt.pdu_type == 0x01, result.name
            # The PDU length header must describe the bytes actually sent, or
            # the target rejects on framing before reaching the sub-item.
            assert pkt.length == len(result.payload) - 6, result.name

    def test_mandatory_user_information_items_stay_valid(self):
        """Maximum Length and Implementation Class UID must survive intact."""
        for result in self._pdus():
            if result.name == 'negotiation_user_information_item_length_overrun':
                continue  # this one deliberately corrupts Maximum Length
            body = result.payload[6:]
            assert b'\x51\x00\x00\x04' in body, result.name
            assert IMPLEMENTATION_CLASS_UID.encode() in body, result.name

    def test_payloads_are_delivered_as_raw_pdus(self):
        """A negotiation attack *is* the association request; wrapping it in a
        C-STORE association would defeat it."""
        for result in self._pdus():
            assert _delivery_kind(_args(), result) == 'pdu', result.name

    def test_user_identity_length_lies_keep_the_declared_value(self):
        by_name = {r.name: r for r in self._pdus()}
        lie = by_name['negotiation_user_identity_primary_length_lie']
        assert lie.metadata['declared_length'] == 0xFFFF
        assert lie.metadata['actual_length'] == 5
        # The oversized length must really be on the wire, not clamped at build.
        assert b'\xff\xff' + b'admin' in lie.payload

    def test_identity_types_cover_every_parser_backed_type(self):
        types = {r.metadata.get('identity_type') for r in self._pdus()}
        # 3/4/5 are the Kerberos, SAML and JWT parsers - the reason this class
        # exists. 1 and 2 cover plain and password-bearing identities.
        assert {1, 2, 3, 4, 5} <= types


# ---------------------------------------------------------------------------
# DIMSE-N normalized services (MPPS / Storage Commitment)
# ---------------------------------------------------------------------------

class TestDimseNAttacks:

    def _cases(self):
        return list(DimseNAttacks.all())

    def test_every_case_is_a_complete_association_sequence(self):
        pytest.importorskip("scapy")
        from c_scare.scapy_dicom import DICOM

        for result in self._cases():
            steps = result.metadata.get('steps')
            assert steps, result.name
            # A DIMSE-N command is meaningless without an association around
            # it, so each case must open with an RQ and carry data.
            assert DICOM(steps[0]).pdu_type == 0x01, result.name
            assert any(DICOM(s).pdu_type == 0x04 for s in steps), result.name
            for step in steps:
                assert DICOM(step).length == len(step) - 6, result.name
            assert b''.join(steps) == result.payload, result.name

    def test_cases_are_delivered_as_sequences(self):
        for result in self._cases():
            assert _delivery_kind(_args(), result) == 'sequence', result.name

    def test_both_normalized_service_classes_are_covered(self):
        services = {r.metadata.get('service_class') for r in self._cases()}
        assert services == {'MPPS', 'Storage Commitment'}

    def test_commitment_targets_the_well_known_sop_instance(self):
        """PS3.4 J.3.1 fixes the Storage Commitment instance UID; a payload
        that invents one would be answered as 'no such instance' and never
        reach the commitment logic."""
        commitment = [r for r in self._cases()
                      if r.metadata.get('service_class') == 'Storage Commitment']
        assert commitment
        for result in commitment:
            assert STORAGE_COMMITMENT_SOP_INSTANCE_UID.encode() in result.payload, \
                result.name

    def test_mpps_state_transition_case_carries_the_illegal_status(self):
        by_name = {r.name: r for r in self._cases()}
        reopen = by_name['dimse_n_mpps_nset_reopen_completed_step']
        assert reopen.metadata['bug_class'] == 'illegal-state-transition'
        assert b'IN PROGRESS' in reopen.payload

    def test_commitment_datasets_nest_referenced_sop_inside_sequence_item(self):
        import struct
        from c_scare.scapy_dicom import DICOM, P_DATA_TF

        by_name = {r.name: r for r in self._cases()}
        for name in (
            'dimse_n_storage_commitment_unstored_instances',
            'dimse_n_storage_commitment_unsolicited_event_report',
        ):
            pdata = DICOM(by_name[name].metadata['steps'][1])[P_DATA_TF]
            data_pdv = pdata.pdv_items[1].data
            seq_idx = data_pdv.index(struct.pack('<HH', 0x0008, 0x1199))
            seq_len = struct.unpack_from('<I', data_pdv, seq_idx + 4)[0]
            assert seq_len > 0, f'{name} has an empty (0008,1199) sequence'
            seq_body = data_pdv[seq_idx + 8:seq_idx + 8 + seq_len]
            assert seq_body[:4] == struct.pack('<HH', 0xFFFE, 0xE000)
            assert struct.pack('<HH', 0x0008, 0x1150) in seq_body
            assert struct.pack('<HH', 0x0008, 0x1155) in seq_body


def test_parser_and_memory_explicit_vr_headers_match_vr_length_width():
    import struct
    from c_scare.attacks import MemoryAttacks, ParserAttacks

    # 32-bit length overrides must use a 32-bit VR (UT/OB), never a 16-bit VR
    # followed by two zero reserved bytes (which Explicit VR reads as length 0).
    len_ovf = ParserAttacks.length_overflow().payload
    assert len_ovf[:12] == b'\x10\x00\x00\x40UT\x00\x00\xfe\xff\xff\xff'

    undef = ParserAttacks.undefined_length_abuse().payload
    assert undef[:12] == b'\xe0\x7f\x10\x00OB\x00\x00\xff\xff\xff\xff'

    max_len = MemoryAttacks.maximum_length_field().payload
    assert max_len[:12] == b'\x10\x00\x00\x40UT\x00\x00\xff\xff\xff\xff'

    # 16-bit string VRs (PN/UI) must not wrap their 2-byte length mod 65536.
    oversized = MemoryAttacks.oversized_string_vr().payload
    assert oversized[:8] == struct.pack('<HH2sH', 0x0010, 0x0010, b'PN', 0xFFFE)
    assert len(oversized) == 8 + 0xFFFE

    vm_bomb = MemoryAttacks.value_multiplicity_bomb().payload
    assert vm_bomb[:8] == struct.pack('<HH2sH', 0x0008, 0x0018, b'UI', 0xFFFE)
    assert len(vm_bomb) == 8 + 0xFFFE

    # OB in private_creator_block_collision is a 32-bit VR in Explicit VR LE.
    collision = ParserAttacks.private_creator_block_collision().payload
    assert collision.endswith(
        struct.pack('<HH2sHI', 0x0009, 0x1001, b'OB', 0, 4) + b'\xde\xad\xbe\xef'
    )


def test_state_machine_setup_associations_carry_mandatory_variable_items():
    from c_scare.attacks import StateMachineAttacks

    for result in (
        StateMachineAttacks.double_association(),
        StateMachineAttacks.release_then_pdata(),
        StateMachineAttacks.incomplete_fragment(),
    ):
        assoc = result.metadata['steps'][0]
        assert assoc[0] == 0x01
        assert len(assoc) > 74, f'{result.name} has an empty A-ASSOCIATE-RQ variable section'
        assert b'\x10\x00' in assoc[74:]
        assert b'\x20\x00' in assoc[74:]
        assert b'\x50\x00' in assoc[74:]


def test_command_injection_includes_16_byte_ae_placeholders_and_routes_to_cstore():
    from c_scare.attacks import CommandInjectionAttacks

    cases = {r.name: r for r in CommandInjectionAttacks.all()}
    for pid in ('semicolon', 'subshell', 'backtick'):
        calling = cases[f'cmd_injection_calling_ae_{pid}']
        called = cases[f'cmd_injection_called_ae_{pid}']
        assert calling.metadata['placeholder'] == '#a'
        assert called.metadata['placeholder'] == '#c'
        assert len(calling.metadata['calling_ae_title']) <= 16
        assert len(called.metadata['called_ae_title']) <= 16
        assert _delivery_kind(_args(), calling) == 'cstore'
        assert _delivery_kind(_args(), called) == 'cstore'


def test_explicit_vr_dictionary_type_confusion_and_invalid_command_sequence():
    from c_scare.attacks import ParserAttacks

    confusion = ParserAttacks.explicit_vr_dictionary_type_confusion()
    assert confusion.metadata['transfer_syntax'] == '1.2.840.10008.1.2.1'
    assert b'\x08\x00\x15\x11LO' in confusion.payload
    assert b'\x28\x00\x10\x00LO' in confusion.payload
    assert b'\x28\x00\x10\x30LO' in confusion.payload
    assert _delivery_kind(_args(), confusion) == 'cstore'

    invalid_cmd = ProtocolAttacks.invalid_command_field()
    assert len(invalid_cmd.metadata['steps']) == 3
    assert [s[0] for s in invalid_cmd.metadata['steps']] == [0x01, 0x04, 0x05]
    assert _delivery_kind(_args(), invalid_cmd) == 'sequence'


def test_patient_ie_bridge_and_dcmtk_366_service_blind_spots():
    import io
    import zipfile
    from c_scare.attacks import (
        LogicAttacks, MemoryAttacks, ParserAttacks, PathTraversalAttacks,
        StateMachineAttacks, StorageSCPAbuseAttacks,
    )
    from c_scare.carrier import Carrier
    from c_scare.file import secondary_capture_carrier
    from c_scare.overlay import carry

    # #1: Cross-service C-FIND/C-MOVE on Storage/Verification contexts.
    cfind_bypass = LogicAttacks.cross_service_cfind_on_storage_context()
    cmove_bypass = LogicAttacks.cross_service_cmove_on_verification_context()
    for case in (cfind_bypass, cmove_bypass):
        assert _delivery_kind(_args(), case) == 'sequence'
        assert [s[0] for s in case.metadata['steps']] == [0x01, 0x04, 0x05]

    # #2: Codestream smaller than DICOM Rows/Columns, enhanced frameOffset OOB,
    # and wrong-VR Rows/Columns uninitialized stack dimensions.
    codestream = MemoryAttacks.compressed_codestream_smaller_than_dicom_dimensions()
    enh = MemoryAttacks.enhanced_multiframe_offset_past_pixel_data()
    uninit_dims = ParserAttacks.missing_or_wrong_vr_image_dimensions()
    assert codestream.metadata['transfer_syntax'] == '1.2.840.10008.1.2.4.50'
    assert enh.metadata['sop_class_uid'] == '1.2.840.10008.5.1.4.1.1.2.1'
    assert b'\x28\x00\x10\x00LO' in uninit_dims.payload

    # Stage-2 DB copy and C-MOVE symlink traversal.
    stage2 = PathTraversalAttacks.stage2_series_db_copy_and_cmove_symlink_traversal()
    assert stage2.metadata['sop_instance_uid'] == './../../tmp/c-scare-stage2-copy'
    assert _delivery_kind(_args(), stage2) == 'cstore'

    # Functional groups, UN VR diffusion, concurrent pool race, IJG16 lossless
    # JPEG, zlib deflate, and charset fallbacks.
    fg = ParserAttacks.functional_group_path_nonleaf_confusion()
    un_vr = LogicAttacks.unknown_vr_pixel_and_diffusion_private_tags()
    pool_race = StateMachineAttacks.concurrent_association_pool_race()
    ijg16 = MemoryAttacks.jpeg_lossless_ijg16_sof3_huffman_oob()
    deflate = MemoryAttacks.deflated_transfer_syntax_zlib_bomb()
    cs_scan = ParserAttacks.charset_iconv_fallback_and_escape_truncation()
    cs_cfind = LogicAttacks.cfind_response_charset_reflection()

    assert b'\x00\x52\x29\x92SQ' in fg.payload
    assert b'\x43\x00\x39\x10UN' in un_vr.payload
    assert pool_race.metadata['concurrent_workers'] == 10
    assert ijg16.metadata['transfer_syntax'] == '1.2.840.10008.1.2.4.70'
    assert deflate.metadata['transfer_syntax'] == '1.2.840.10008.1.2.1.99'
    assert b'ISO 2022 IR 13' in cs_scan.payload
    assert _delivery_kind(_args(), cs_cfind) == 'sequence'



