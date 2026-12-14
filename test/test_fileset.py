# SPDX-License-Identifier: GPL-2.0-only
"""Logical PS3.10/PS3.11 File-set harness tests."""

from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pydicom
import pytest
from pydicom.fileset import FileSet
from pydicom.uid import ExplicitVRLittleEndian
from pydicom.uid import JPEG2000Lossless

from c_scare.file import secondary_capture_carrier
from c_scare import runner
from c_scare import fileset as fileset_module
from c_scare.attacks import FileSetAttacks
from c_scare.fileset import (
    STD_GEN_CD, FileSetError, FileSetMutation,
    build_dicomdir_traversal_payload, build_fileset, inspect_fileset,
    mutate_fileset,
)


def test_pydicom_builds_valid_std_gen_cd_fileset(tmp_path):
    root = tmp_path / 'media'

    report = build_fileset([secondary_capture_carrier()], root)

    assert report.valid
    assert report.profile is STD_GEN_CD
    assert report.profile.physical_media_checked is False
    assert report.instance_count == 1
    assert (root / 'DICOMDIR').is_file()

    loaded = FileSet(root / 'DICOMDIR')
    assert len(loaded) == 1
    instance = next(iter(loaded))
    assert all(len(component) <= 8 for component in Path(instance.FileID).parts)
    assert Path(instance.path).is_file()

    dicomdir = pydicom.dcmread(root / 'DICOMDIR')
    assert dicomdir.file_meta.TransferSyntaxUID == ExplicitVRLittleEndian
    assert [record.DirectoryRecordType
            for record in dicomdir.DirectoryRecordSequence] == [
                'PATIENT', 'STUDY', 'SERIES', 'IMAGE']
    assert dicomdir.OffsetOfTheFirstDirectoryRecordOfTheRootDirectoryEntity

    image = pydicom.dcmread(instance.path)
    assert image.PatientName == pydicom.dcmread(
        BytesIO(secondary_capture_carrier())).PatientName
    assert inspect_fileset(root).valid


def test_std_gen_cd_normalizes_implicit_vr_member(tmp_path):
    root = tmp_path / 'media'

    report = build_fileset([
        secondary_capture_carrier(
            transfer_syntax='1.2.840.10008.1.2')], root)

    assert report.valid
    instance = next(iter(FileSet(root / 'DICOMDIR')))
    assert pydicom.dcmread(instance.path).file_meta.TransferSyntaxUID == \
        ExplicitVRLittleEndian


def test_std_gen_cd_rejects_unsupported_compressed_member(tmp_path):
    dataset = pydicom.dcmread(BytesIO(secondary_capture_carrier()))
    dataset.file_meta.TransferSyntaxUID = JPEG2000Lossless

    with pytest.raises(FileSetError, match='cannot safely normalize'):
        build_fileset([dataset], tmp_path / 'media')


def test_std_gen_cd_checks_declared_sop_class_set(tmp_path):
    root = tmp_path / 'media'
    build_fileset([secondary_capture_carrier()], root)

    report = inspect_fileset(
        root, declared_sop_classes={'1.2.840.10008.5.1.4.1.1.2'})

    assert 'profile.sop-class' in {issue.code for issue in report.issues}


def test_std_gen_cd_copies_conditional_directory_keys(tmp_path):
    dataset = pydicom.dcmread(BytesIO(secondary_capture_carrier()))
    dataset.ImageType = ['DERIVED', 'SECONDARY']
    reference = pydicom.dataset.Dataset()
    reference.ReferencedSOPClassUID = dataset.SOPClassUID
    reference.ReferencedSOPInstanceUID = dataset.SOPInstanceUID
    dataset.ReferencedImageSequence = [reference]
    root = tmp_path / 'media'

    report = build_fileset([dataset], root)

    assert report.valid
    dicomdir = pydicom.dcmread(root / 'DICOMDIR')
    image_record = dicomdir.DirectoryRecordSequence[-1]
    assert image_record.ImageType == ['DERIVED', 'SECONDARY']
    assert image_record.ReferencedImageSequence == \
        dataset.ReferencedImageSequence


@pytest.fixture
def valid_fileset(tmp_path):
    root = tmp_path / 'valid-media'
    build_fileset([secondary_capture_carrier()], root)
    return root


@pytest.mark.parametrize('value', [
    '../OUTSIDE', r'..\OUTSIDE', '/OUTSIDE', r'C:\OUTSIDE',
    r'C:OUTSIDE', r'\\server\share\OUTSIDE', '..', 'FILE:STREAM',
])
def test_physical_member_move_cannot_escape_output(valid_fileset, tmp_path, value):
    sentinel = tmp_path / 'OUTSIDE'
    sentinel.write_bytes(b'unchanged')
    with pytest.raises(FileSetError, match='relative basenames|escapes'):
        mutate_fileset(valid_fileset, tmp_path / 'output',
                       FileSetMutation.FILE_ID_COMPONENT, value=value)
    assert sentinel.read_bytes() == b'unchanged'
    assert inspect_fileset(valid_fileset).valid


def test_physical_member_move_rejects_resolving_symlink_escape(
        valid_fileset, tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    link = valid_fileset / 'LINK'
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip('directory symlinks unavailable')
    directory = pydicom.dcmread(valid_fileset / 'DICOMDIR')
    with pytest.raises(FileSetError, match='escapes'):
        fileset_module._move_referenced_file(
            valid_fileset, directory, ('LINK', 'MEMBER'))
    assert not (outside / 'MEMBER').exists()


def test_mutation_output_must_not_overlap_source(valid_fileset):
    with pytest.raises(FileSetError, match='must not overlap'):
        mutate_fileset(valid_fileset, valid_fileset / 'nested' / 'output',
                       FileSetMutation.MISSING_FILE)


@pytest.mark.parametrize('mutation,value,expected', [
    (FileSetMutation.REFERENCED_FILE_ID, r'..\..\..\TARGET',
     'fileset.path-escape'),
    (FileSetMutation.FILE_ID_COMPONENT, 'BAD-NAME',
     'fileset.file-id-character'),
    (FileSetMutation.FILE_ID_DEPTH, None, 'fileset.file-id-depth'),
    (FileSetMutation.MISSING_FILE, None, 'fileset.missing-file'),
    (FileSetMutation.UNREFERENCED_FILE, None, 'fileset.unreferenced-file'),
    (FileSetMutation.CORRUPT_FILE, None, 'fileset.instance-parse'),
    (FileSetMutation.SOP_CLASS_REFERENCE, None,
     'fileset.sop-class-mismatch'),
    (FileSetMutation.SOP_INSTANCE_REFERENCE, None,
     'fileset.sop-instance-mismatch'),
    (FileSetMutation.TRANSFER_SYNTAX_REFERENCE, None,
     'fileset.transfer-syntax-mismatch'),
    (FileSetMutation.PROFILE_TRANSFER_SYNTAX, None,
     'profile.transfer-syntax'),
    (FileSetMutation.MEMBER_META_SOP_CLASS, None,
     'fileset.member-sop-class'),
    (FileSetMutation.MEMBER_META_SOP_INSTANCE, None,
     'fileset.member-sop-instance'),
    (FileSetMutation.PROFILE_IMAGE_TYPE_KEY, None,
     'profile.image-type-key'),
    (FileSetMutation.PROFILE_REFERENCED_IMAGE_KEY, None,
     'profile.referenced-image-key'),
    (FileSetMutation.DUPLICATE_FILE_ID, None,
     'fileset.duplicate-file-id'),
    (FileSetMutation.RECORD_TYPE, None, 'fileset.record-type'),
    (FileSetMutation.DIRECTORY_KEY, 'IMAGE:InstanceNumber',
     'fileset.directory-key'),
    (FileSetMutation.DUPLICATE_PATIENT_ID, None, 'fileset.patient-id'),
    (FileSetMutation.DUPLICATE_STUDY_UID, None, 'fileset.study-uid'),
    (FileSetMutation.DUPLICATE_SERIES_UID, None, 'fileset.series-uid'),
    (FileSetMutation.FILE_SET_CONSISTENCY, None,
     'fileset.consistency-flag'),
    (FileSetMutation.DICOMDIR_SOP_INSTANCE, None,
     'fileset.dicomdir-sop-instance'),
    (FileSetMutation.DICOMDIR_META_VERSION, None,
     'fileset.dicomdir-meta-version'),
    (FileSetMutation.DESCRIPTOR_FILE_ID, None,
     'fileset.descriptor-path-escape'),
    (FileSetMutation.MISSING_DESCRIPTOR_FILE, None,
     'fileset.descriptor-missing-file'),
    (FileSetMutation.OFFSET_CYCLE, None, 'fileset.offset-cycle'),
    (FileSetMutation.OFFSET_MISSING_TARGET, None, 'fileset.offset-target'),
    (FileSetMutation.ROOT_FIRST_OFFSET, None, 'fileset.offset-root'),
    (FileSetMutation.ROOT_LAST_OFFSET, None, 'fileset.offset-root'),
    (FileSetMutation.ORPHAN_RECORD, None, 'fileset.orphan-record'),
    (FileSetMutation.INACTIVE_RECORD, None, 'fileset.record-in-use'),
    (FileSetMutation.DICOMDIR_SOP_CLASS, None,
     'fileset.dicomdir-sop-class'),
    (FileSetMutation.DICOMDIR_TRANSFER_SYNTAX, None,
     'fileset.dicomdir-transfer-syntax'),
    (FileSetMutation.FILE_SET_ID, None, 'fileset.id'),
    (FileSetMutation.MISSING_DICOMDIR, None, 'fileset.dicomdir'),
    (FileSetMutation.MISPLACED_DICOMDIR, None, 'fileset.dicomdir'),
    (FileSetMutation.CORRUPT_DICOMDIR, None, 'fileset.dicomdir-parse'),
    (FileSetMutation.EMPTY_DIRECTORY, None, 'fileset.empty-directory'),
    (FileSetMutation.DUPLICATE_DICOMDIR, None,
     'fileset.dicomdir-count'),
])
def test_each_fileset_mutation_reaches_its_intended_boundary(
        valid_fileset, tmp_path, mutation, value, expected):
    output = tmp_path / mutation.value

    report = mutate_fileset(
        valid_fileset, output, mutation, value=value)

    assert not report.valid
    issue_codes = {issue.code for issue in report.issues}
    assert expected in issue_codes
    if mutation not in {
            FileSetMutation.OFFSET_CYCLE,
            FileSetMutation.OFFSET_MISSING_TARGET,
            FileSetMutation.ROOT_FIRST_OFFSET,
            FileSetMutation.ROOT_LAST_OFFSET,
            FileSetMutation.ORPHAN_RECORD,
            FileSetMutation.EMPTY_DIRECTORY,
    }:
        assert not {code for code in issue_codes
                    if code.startswith('fileset.offset')}
    if mutation is FileSetMutation.MISSING_DICOMDIR:
        assert not any(output.rglob('DICOMDIR'))
    elif mutation is FileSetMutation.MISPLACED_DICOMDIR:
        assert not (output / 'DICOMDIR').exists()
        assert (output / 'NESTED' / 'DICOMDIR').is_file()
    else:
        assert (output / 'DICOMDIR').is_file()


def test_traversal_payload_keeps_pydicom_hierarchy_offsets():
    payload = build_dicomdir_traversal_payload(r'..\..\..\TARGET')
    dataset = pydicom.dcmread(BytesIO(payload))

    assert dataset.OffsetOfTheFirstDirectoryRecordOfTheRootDirectoryEntity
    assert [record.DirectoryRecordType
            for record in dataset.DirectoryRecordSequence] == [
                'PATIENT', 'STUDY', 'SERIES', 'IMAGE']
    assert dataset.DirectoryRecordSequence[-1].ReferencedFileID == [
        '..', '..', '..', 'TARGET']

    with TemporaryDirectory() as directory:
        path = Path(directory) / 'DICOMDIR'
        path.write_bytes(payload)
        with pytest.raises(PermissionError, match='inside the DICOMDIR root'):
            FileSet(path)


def test_traversal_payload_is_reproducible():
    first = build_dicomdir_traversal_payload(r'..\..\TARGET')
    fileset_module._valid_dicomdir_baseline.cache_clear()
    second = build_dicomdir_traversal_payload(r'..\..\TARGET')
    assert first == second


def test_media_cli_build_inspect_and_mutate(tmp_path, capsys):
    source = tmp_path / 'source.dcm'
    source.write_bytes(secondary_capture_carrier())
    media = tmp_path / 'media'
    malformed = tmp_path / 'malformed'

    assert runner.main([
        'media', 'build', str(media), str(source)]) == 0
    assert runner.main(['media', 'inspect', str(media)]) == 0
    assert runner.main([
        'media', 'mutate', str(media), str(malformed),
        FileSetMutation.MISSING_FILE.value]) == 0

    output = capsys.readouterr().out
    assert 'VALID: STD-GEN-CD logical File-set' in output
    assert 'Created intentional mutation: missing-file' in output
    assert 'fileset.missing-file' in output
    assert runner.main(['media', 'inspect', str(malformed)]) == 1


def test_mutation_refuses_an_invalid_baseline(valid_fileset, tmp_path):
    first = tmp_path / 'first'
    second = tmp_path / 'second'
    mutate_fileset(valid_fileset, first, FileSetMutation.MISSING_FILE)

    with pytest.raises(FileSetError, match='mutation source is not valid'):
        mutate_fileset(first, second, FileSetMutation.OFFSET_CYCLE)


def test_media_cli_materializes_complete_attack_catalog(
        valid_fileset, tmp_path):
    output = tmp_path / 'media-attacks'

    assert runner.main([
        'media', 'attacks', str(valid_fileset), str(output)]) == 0

    manifest = json.loads((output / 'manifest.json').read_text())
    expected = {case.name: case for case in FileSetAttacks.all()}
    assert {item['name'] for item in manifest['attacks']} == set(expected)
    assert manifest['physical_media_checked'] is False
    for item in manifest['attacks']:
        case = expected[item['name']]
        assert item['expected_issue'] == case.expected_issue
        assert case.expected_issue in item['observed_issues']
        attack_root = output / item['path']
        if case.mutation is FileSetMutation.MISSING_DICOMDIR:
            assert not any(attack_root.rglob('DICOMDIR'))
        elif case.mutation is FileSetMutation.MISPLACED_DICOMDIR:
            assert (attack_root / 'NESTED' / 'DICOMDIR').is_file()
        else:
            assert (attack_root / 'DICOMDIR').is_file()