# SPDX-License-Identifier: GPL-2.0-only
"""Logical DICOM File-set construction and inspection.

pydicom owns DICOMDIR creation and parsing. This module adds the external
PS3.10/PS3.11 constraints needed by C-SCARE's media harness, beginning with the
unsecured STD-GEN-CD profile. Physical CD-R/ISO 9660 image generation remains a
separate Part 12 layer.
"""

import copy
import os
import re
import shutil
import struct
import warnings
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Iterable, List, Mapping, Optional, Sequence, Tuple, Union

import pydicom
from pydicom.dataelem import DataElement
from pydicom.dataset import Dataset, validate_file_meta
from pydicom.fileset import FileSet
from pydicom.uid import (
    ExplicitVRLittleEndian, ImplicitVRLittleEndian, UID, generate_uid,
)

from .carrier import Carrier

__all__ = [
    'MediaProfile', 'MediaIssue', 'FileSetReport', 'FileSetError',
    'FileSetMutation', 'STD_GEN_CD', 'MEDIA_PROFILES', 'build_fileset',
    'inspect_fileset', 'mutate_fileset', 'build_dicomdir_traversal_payload',
]


MEDIA_DIRECTORY_SOP_CLASS_UID = '1.2.840.10008.1.3.10'
_FILE_ID_COMPONENT = re.compile(r'^[A-Z0-9_]{1,8}$')
_FILE_SET_ID = re.compile(r'^[A-Z0-9_]{0,16}$')


@dataclass(frozen=True)
class MediaProfile:
    """The executable subset of one PS3.11 media application profile."""

    identifier: str
    medium: str
    media_format: str
    transfer_syntaxes: Tuple[str, ...]
    roles: Tuple[str, ...]
    conditional_directory_keys: Tuple[Tuple[str, str], ...] = ()
    secure: bool = False
    physical_media_checked: bool = False


STD_GEN_CD = MediaProfile(
    identifier='STD-GEN-CD',
    medium='120 mm CD-R',
    media_format='ISO/IEC 9660',
    transfer_syntaxes=(str(ExplicitVRLittleEndian),),
    roles=('FSC', 'FSR', 'FSU'),
    conditional_directory_keys=(
        ('IMAGE', 'ImageType'),
        ('IMAGE', 'ReferencedImageSequence'),
    ),
)

MEDIA_PROFILES: Mapping[str, MediaProfile] = MappingProxyType({
    STD_GEN_CD.identifier: STD_GEN_CD,
})


@dataclass(frozen=True)
class MediaIssue:
    code: str
    message: str
    path: Optional[str] = None


@dataclass
class FileSetReport:
    root: Path
    profile: MediaProfile
    issues: List[MediaIssue] = field(default_factory=list)
    instance_count: int = 0
    referenced_files: Tuple[str, ...] = ()
    sop_classes: Tuple[str, ...] = ()

    @property
    def valid(self) -> bool:
        """Whether the logical File-set satisfies the checked profile rules."""
        return not self.issues

    def add(self, code: str, message: str,
            path: Optional[Union[str, os.PathLike]] = None) -> None:
        self.issues.append(MediaIssue(
            code, message, None if path is None else os.fspath(path)))


class FileSetError(ValueError):
    """A File-set could not be built or inspected."""


class FileSetMutation(str, Enum):
    REFERENCED_FILE_ID = 'referenced-file-id'
    FILE_ID_COMPONENT = 'file-id-component'
    FILE_ID_DEPTH = 'file-id-depth'
    MISSING_FILE = 'missing-file'
    UNREFERENCED_FILE = 'unreferenced-file'
    CORRUPT_FILE = 'corrupt-file'
    SOP_CLASS_REFERENCE = 'sop-class-reference'
    SOP_INSTANCE_REFERENCE = 'sop-instance-reference'
    TRANSFER_SYNTAX_REFERENCE = 'transfer-syntax-reference'
    PROFILE_TRANSFER_SYNTAX = 'profile-transfer-syntax'
    MEMBER_META_SOP_CLASS = 'member-meta-sop-class'
    MEMBER_META_SOP_INSTANCE = 'member-meta-sop-instance'
    PROFILE_IMAGE_TYPE_KEY = 'profile-image-type-key'
    PROFILE_REFERENCED_IMAGE_KEY = 'profile-referenced-image-key'
    DUPLICATE_FILE_ID = 'duplicate-file-id'
    RECORD_TYPE = 'record-type'
    DIRECTORY_KEY = 'directory-key'
    DUPLICATE_PATIENT_ID = 'duplicate-patient-id'
    DUPLICATE_STUDY_UID = 'duplicate-study-uid'
    DUPLICATE_SERIES_UID = 'duplicate-series-uid'
    FILE_SET_CONSISTENCY = 'file-set-consistency'
    DICOMDIR_SOP_INSTANCE = 'dicomdir-sop-instance'
    DICOMDIR_META_VERSION = 'dicomdir-meta-version'
    DESCRIPTOR_FILE_ID = 'descriptor-file-id'
    MISSING_DESCRIPTOR_FILE = 'missing-descriptor-file'
    OFFSET_CYCLE = 'offset-cycle'
    OFFSET_MISSING_TARGET = 'offset-missing-target'
    ROOT_FIRST_OFFSET = 'root-first-offset'
    ROOT_LAST_OFFSET = 'root-last-offset'
    ORPHAN_RECORD = 'orphan-record'
    INACTIVE_RECORD = 'inactive-record'
    DICOMDIR_SOP_CLASS = 'dicomdir-sop-class'
    DICOMDIR_TRANSFER_SYNTAX = 'dicomdir-transfer-syntax'
    FILE_SET_ID = 'file-set-id'
    MISSING_DICOMDIR = 'missing-dicomdir'
    MISPLACED_DICOMDIR = 'misplaced-dicomdir'
    CORRUPT_DICOMDIR = 'corrupt-dicomdir'
    EMPTY_DIRECTORY = 'empty-directory'
    DUPLICATE_DICOMDIR = 'duplicate-dicomdir'


_MUTATION_ISSUE = {
    FileSetMutation.REFERENCED_FILE_ID: 'fileset.path-escape',
    FileSetMutation.FILE_ID_COMPONENT: 'fileset.file-id-character',
    FileSetMutation.FILE_ID_DEPTH: 'fileset.file-id-depth',
    FileSetMutation.MISSING_FILE: 'fileset.missing-file',
    FileSetMutation.UNREFERENCED_FILE: 'fileset.unreferenced-file',
    FileSetMutation.CORRUPT_FILE: 'fileset.instance-parse',
    FileSetMutation.SOP_CLASS_REFERENCE: 'fileset.sop-class-mismatch',
    FileSetMutation.SOP_INSTANCE_REFERENCE: 'fileset.sop-instance-mismatch',
    FileSetMutation.TRANSFER_SYNTAX_REFERENCE:
        'fileset.transfer-syntax-mismatch',
    FileSetMutation.PROFILE_TRANSFER_SYNTAX: 'profile.transfer-syntax',
    FileSetMutation.MEMBER_META_SOP_CLASS: 'fileset.member-sop-class',
    FileSetMutation.MEMBER_META_SOP_INSTANCE: 'fileset.member-sop-instance',
    FileSetMutation.PROFILE_IMAGE_TYPE_KEY: 'profile.image-type-key',
    FileSetMutation.PROFILE_REFERENCED_IMAGE_KEY:
        'profile.referenced-image-key',
    FileSetMutation.DUPLICATE_FILE_ID: 'fileset.duplicate-file-id',
    FileSetMutation.RECORD_TYPE: 'fileset.record-type',
    FileSetMutation.DIRECTORY_KEY: 'fileset.directory-key',
    FileSetMutation.DUPLICATE_PATIENT_ID: 'fileset.patient-id',
    FileSetMutation.DUPLICATE_STUDY_UID: 'fileset.study-uid',
    FileSetMutation.DUPLICATE_SERIES_UID: 'fileset.series-uid',
    FileSetMutation.FILE_SET_CONSISTENCY: 'fileset.consistency-flag',
    FileSetMutation.DICOMDIR_SOP_INSTANCE:
        'fileset.dicomdir-sop-instance',
    FileSetMutation.DICOMDIR_META_VERSION: 'fileset.dicomdir-meta-version',
    FileSetMutation.DESCRIPTOR_FILE_ID: 'fileset.descriptor-path-escape',
    FileSetMutation.MISSING_DESCRIPTOR_FILE:
        'fileset.descriptor-missing-file',
    FileSetMutation.OFFSET_CYCLE: 'fileset.offset-cycle',
    FileSetMutation.OFFSET_MISSING_TARGET: 'fileset.offset-target',
    FileSetMutation.ROOT_FIRST_OFFSET: 'fileset.offset-root',
    FileSetMutation.ROOT_LAST_OFFSET: 'fileset.offset-root',
    FileSetMutation.ORPHAN_RECORD: 'fileset.orphan-record',
    FileSetMutation.INACTIVE_RECORD: 'fileset.record-in-use',
    FileSetMutation.DICOMDIR_SOP_CLASS: 'fileset.dicomdir-sop-class',
    FileSetMutation.DICOMDIR_TRANSFER_SYNTAX:
        'fileset.dicomdir-transfer-syntax',
    FileSetMutation.FILE_SET_ID: 'fileset.id',
    FileSetMutation.MISSING_DICOMDIR: 'fileset.dicomdir',
    FileSetMutation.MISPLACED_DICOMDIR: 'fileset.dicomdir',
    FileSetMutation.CORRUPT_DICOMDIR: 'fileset.dicomdir-parse',
    FileSetMutation.EMPTY_DIRECTORY: 'fileset.empty-directory',
    FileSetMutation.DUPLICATE_DICOMDIR: 'fileset.dicomdir-count',
}

_PROFILE_DIRECTORY_KEY_ISSUES = {
    'ImageType': 'profile.image-type-key',
    'ReferencedImageSequence': 'profile.referenced-image-key',
}

_REQUIRED_DIRECTORY_KEYS = {
    'PATIENT': (('PatientName', False), ('PatientID', True)),
    'STUDY': (
        ('StudyDate', True),
        ('StudyTime', True),
        ('StudyDescription', False),
        ('StudyInstanceUID', True),
        ('StudyID', True),
        ('AccessionNumber', False),
    ),
    'SERIES': (
        ('Modality', True),
        ('SeriesInstanceUID', True),
        ('SeriesNumber', True),
    ),
    'IMAGE': (('InstanceNumber', True),),
}


def _profile(value: Union[str, MediaProfile]) -> MediaProfile:
    if isinstance(value, MediaProfile):
        return value
    try:
        return MEDIA_PROFILES[value]
    except KeyError as exc:
        raise FileSetError(f'unsupported media profile {value!r}') from exc


def _root_and_dicomdir(path: Union[str, os.PathLike]) -> Tuple[Path, Path]:
    value = Path(path).resolve()
    if value.name.upper() == 'DICOMDIR':
        return value.parent, value
    return value, value / 'DICOMDIR'


def _components(value) -> Tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    try:
        return tuple(str(part) for part in value)
    except TypeError:
        return (str(value),)


def _inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _is_part10(path: Path) -> bool:
    try:
        with path.open('rb') as stream:
            header = stream.read(132)
            return len(header) == 132 and header[128:132] == b'DICM'
    except OSError:
        return False


def _has_value(dataset: Dataset, keyword: str) -> bool:
    if keyword not in dataset:
        return False
    value = _data_element(dataset, keyword).value
    return value is not None and str(value) != ''


def _data_element(dataset: Dataset, keyword: str) -> DataElement:
    element = dataset.data_element(keyword)
    if element is None:
        raise FileSetError(f'DICOM element {keyword} is missing')
    return element


def _expected_record_type(instance: Dataset) -> Optional[str]:
    try:
        file_set = FileSet()
        file_instance = file_set.add(copy.deepcopy(instance))
        return str(file_instance.node._record.DirectoryRecordType)
    except Exception:
        return None


def _validate_offsets(dataset: Dataset, report: FileSetReport) -> bool:
    records = list(getattr(dataset, 'DirectoryRecordSequence', []))
    by_offset = {}
    for record in records:
        offset = int(getattr(record, 'seq_item_tell', 0) or 0)
        if not offset or offset in by_offset:
            report.add(
                'fileset.offset-record',
                f'invalid or duplicate directory record offset {offset}')
            continue
        by_offset[offset] = record

    first = int(getattr(
        dataset, 'OffsetOfTheFirstDirectoryRecordOfTheRootDirectoryEntity', 0)
        or 0)
    last = int(getattr(
        dataset, 'OffsetOfTheLastDirectoryRecordOfTheRootDirectoryEntity', 0)
        or 0)
    if records and first not in by_offset:
        report.add('fileset.offset-root', f'root first offset {first} is invalid')
        return False
    if records and last not in by_offset:
        report.add('fileset.offset-root', f'root last offset {last} is invalid')
        return False

    visited = set()
    active = set()
    top_level = []

    def walk_chain(offset: int, collect_top: bool = False) -> None:
        while offset:
            if offset in active or offset in visited:
                report.add(
                    'fileset.offset-cycle',
                    f'directory record graph revisits offset {offset}')
                return
            record = by_offset.get(offset)
            if record is None:
                report.add(
                    'fileset.offset-target',
                    f'directory record points to missing offset {offset}')
                return
            if collect_top:
                top_level.append(offset)
            active.add(offset)
            lower = int(getattr(
                record, 'OffsetOfReferencedLowerLevelDirectoryEntity', 0) or 0)
            if lower:
                walk_chain(lower)
            active.remove(offset)
            visited.add(offset)
            offset = int(getattr(
                record, 'OffsetOfTheNextDirectoryRecord', 0) or 0)

    if first:
        walk_chain(first, collect_top=True)
    if top_level and top_level[-1] != last:
        report.add(
            'fileset.offset-root',
            f'root last offset {last} does not match {top_level[-1]}')
    unreachable = sorted(set(by_offset) - visited)
    if unreachable:
        report.add(
            'fileset.orphan-record',
            f'{len(unreachable)} directory record(s) are unreachable')
    return not any(issue.code.startswith('fileset.offset')
                   for issue in report.issues)


def inspect_fileset(
        path: Union[str, os.PathLike], *,
        profile: Union[str, MediaProfile] = STD_GEN_CD,
        declared_sop_classes: Optional[Iterable[str]] = None) -> FileSetReport:
    """Inspect the logical DICOM File-set rooted at ``path``.

    This validates the DICOM data and file-service portion of STD-GEN-CD. It
    does not claim that the directory has been mastered as ISO/IEC 9660 on a
    120 mm CD-R.
    """
    selected = _profile(profile)
    root, dicomdir = _root_and_dicomdir(path)
    report = FileSetReport(root, selected)
    if not root.is_dir():
        report.add('fileset.root', 'File-set root is not a directory', root)
        return report

    found_dicomdirs = [item for item in root.rglob('*')
                       if item.is_file() and item.name.upper() == 'DICOMDIR']
    if not dicomdir.is_file():
        report.add('fileset.dicomdir', 'DICOMDIR is not in the File-set root')
        return report
    if len(found_dicomdirs) != 1:
        report.add(
            'fileset.dicomdir-count',
            f'expected one DICOMDIR, found {len(found_dicomdirs)}')

    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            dataset = pydicom.dcmread(dicomdir, force=False)
            validate_file_meta(dataset.file_meta, enforce_standard=True)
    except Exception as exc:
        report.add('fileset.dicomdir-parse', str(exc), dicomdir)
        return report

    if str(dataset.file_meta.MediaStorageSOPClassUID) != \
            MEDIA_DIRECTORY_SOP_CLASS_UID:
        report.add(
            'fileset.dicomdir-sop-class',
            'DICOMDIR does not use Media Storage Directory Storage')
    if str(dataset.file_meta.TransferSyntaxUID) != str(ExplicitVRLittleEndian):
        report.add(
            'fileset.dicomdir-transfer-syntax',
            'DICOMDIR must use Explicit VR Little Endian')
    meta_version = bytes(getattr(
        dataset.file_meta, 'FileMetaInformationVersion', b''))
    if len(meta_version) < 2 or not meta_version[1] & 0x01:
        report.add(
            'fileset.dicomdir-meta-version',
            'DICOMDIR File Meta Information does not indicate version 1')
    file_set_uid = str(getattr(
        dataset.file_meta, 'MediaStorageSOPInstanceUID', '') or '')
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        uid_valid = bool(file_set_uid and UID(file_set_uid).is_valid)
    if not uid_valid:
        report.add(
            'fileset.dicomdir-sop-instance',
            'DICOMDIR SOP Instance UID must be a valid File-set UID')
    if 'FileSetID' not in dataset:
        report.add('fileset.id', 'File-set ID element is missing')
    elif not _FILE_SET_ID.fullmatch(str(dataset.FileSetID or '')):
        report.add(
            'fileset.id',
            'File-set ID must be 0-16 uppercase letters, digits, or underscores')
    consistency = getattr(dataset, 'FileSetConsistencyFlag', None)
    if consistency is None or int(consistency) != 0:
        report.add(
            'fileset.consistency-flag',
            'File-set Consistency Flag must be present with value 0000H')

    if 'FileSetDescriptorFileID' in dataset:
        descriptor_components = _components(dataset.FileSetDescriptorFileID)
        descriptor_id = '\\'.join(descriptor_components)
        if not (1 <= len(descriptor_components) <= 8):
            report.add(
                'fileset.descriptor-file-id-depth',
                f'{descriptor_id!r} must contain one to eight components')
        for component in descriptor_components:
            if not _FILE_ID_COMPONENT.fullmatch(component):
                report.add(
                    'fileset.descriptor-file-id-character',
                    f'invalid descriptor File ID component {component!r}')
        descriptor_path = root.joinpath(*descriptor_components)
        if not _inside(root, descriptor_path):
            report.add(
                'fileset.descriptor-path-escape',
                f'Descriptor File ID {descriptor_id!r} escapes the File-set root')
        elif not descriptor_path.is_file():
            report.add(
                'fileset.descriptor-missing-file',
                f'Descriptor file {descriptor_id!r} does not exist',
                descriptor_path)

    records = list(getattr(dataset, 'DirectoryRecordSequence', []))
    if not records:
        report.add(
            'fileset.empty-directory',
            f'{selected.identifier} requires non-empty directory information')
    graph_valid = _validate_offsets(dataset, report)
    record_types = {str(getattr(record, 'DirectoryRecordType', ''))
                    for record in records}
    for record in records:
        record_type = str(getattr(record, 'DirectoryRecordType', ''))
        if int(getattr(record, 'RecordInUseFlag', 0) or 0) != 0xFFFF:
            report.add(
                'fileset.record-in-use',
                f'{record_type or "unknown"} '
                'directory record is not marked in use')
        for keyword, requires_value in _REQUIRED_DIRECTORY_KEYS.get(
                record_type, ()):
            if keyword not in record or requires_value and not _has_value(
                    record, keyword):
                report.add(
                    'fileset.directory-key',
                    f'{record_type} directory record requires {keyword}')
    for required in ('PATIENT', 'STUDY', 'SERIES'):
        if required not in record_types:
            report.add(
                'fileset.directory-hierarchy',
                f'missing required {required} directory record')

    for record_type, keyword, code, label in (
            ('PATIENT', 'PatientID', 'fileset.patient-id', 'Patient ID'),
            ('STUDY', 'StudyInstanceUID', 'fileset.study-uid',
             'Study Instance UID'),
            ('SERIES', 'SeriesInstanceUID', 'fileset.series-uid',
             'Series Instance UID')):
        values = [str(record.data_element(keyword).value)
                  for record in records
                  if getattr(record, 'DirectoryRecordType', None) == record_type
                  and keyword in record and _has_value(record, keyword)]
        if len(values) != len(set(values)):
            report.add(code, f'{label} must be unique in the File-set')

    declared = None if declared_sop_classes is None else {
        str(value) for value in declared_sop_classes}
    referenced = []
    referenced_ids = set()
    sop_classes = set()
    paths_safe = True
    for record in records:
        if 'ReferencedFileID' not in record:
            continue
        components = _components(record.ReferencedFileID)
        file_id = '\\'.join(components)
        referenced.append(file_id)
        if components in referenced_ids:
            report.add(
                'fileset.duplicate-file-id',
                f'Referenced File ID {file_id!r} is used by multiple records')
        referenced_ids.add(components)
        if not (1 <= len(components) <= 8):
            report.add(
                'fileset.file-id-depth',
                f'{file_id!r} must contain one to eight components')
        for component in components:
            if not _FILE_ID_COMPONENT.fullmatch(component):
                report.add(
                    'fileset.file-id-character',
                    f'invalid File ID component {component!r}')

        target = root.joinpath(*components)
        if not _inside(root, target):
            report.add(
                'fileset.path-escape',
                f'Referenced File ID {file_id!r} escapes the File-set root')
            paths_safe = False
            continue
        if not target.is_file():
            report.add(
                'fileset.missing-file',
                f'Referenced file {file_id!r} does not exist', target)
            paths_safe = False
            continue
        try:
            instance = pydicom.dcmread(target, force=False)
            validate_file_meta(instance.file_meta, enforce_standard=True)
        except Exception as exc:
            report.add('fileset.instance-parse', str(exc), target)
            continue

        actual_class = str(instance.file_meta.MediaStorageSOPClassUID)
        actual_instance = str(instance.file_meta.MediaStorageSOPInstanceUID)
        actual_syntax = str(instance.file_meta.TransferSyntaxUID)
        sop_classes.add(actual_class)
        expected_record_type = _expected_record_type(instance)
        actual_record_type = str(getattr(record, 'DirectoryRecordType', ''))
        if expected_record_type and actual_record_type != expected_record_type:
            report.add(
                'fileset.record-type',
                f'{file_id!r} uses {actual_record_type or "no"} directory '
                f'record type instead of {expected_record_type}')
        if actual_class != str(getattr(instance, 'SOPClassUID', '')):
            report.add(
                'fileset.member-sop-class',
                f'{file_id!r} File Meta SOP Class differs from its Data Set')
        if actual_instance != str(getattr(instance, 'SOPInstanceUID', '')):
            report.add(
                'fileset.member-sop-instance',
                f'{file_id!r} File Meta SOP Instance differs from its Data Set')
        if actual_class != str(getattr(
                record, 'ReferencedSOPClassUIDInFile', '')):
            report.add(
                'fileset.sop-class-mismatch',
                f'{file_id!r} SOP Class differs from its directory record')
        if actual_instance != str(getattr(
                record, 'ReferencedSOPInstanceUIDInFile', '')):
            report.add(
                'fileset.sop-instance-mismatch',
                f'{file_id!r} SOP Instance differs from its directory record')
        if actual_syntax != str(getattr(
                record, 'ReferencedTransferSyntaxUIDInFile', '')):
            report.add(
                'fileset.transfer-syntax-mismatch',
                f'{file_id!r} Transfer Syntax differs from its directory record')
        if actual_syntax not in selected.transfer_syntaxes:
            report.add(
                'profile.transfer-syntax',
                f'{selected.identifier} does not allow {actual_syntax}', target)
        if declared is not None and actual_class not in declared:
            report.add(
                'profile.sop-class',
                f'{actual_class} is not in the declared SOP Class set', target)
        for record_type, keyword in selected.conditional_directory_keys:
            if str(record.DirectoryRecordType) != record_type:
                continue
            if keyword not in instance:
                continue
            issue_code = _PROFILE_DIRECTORY_KEY_ISSUES[keyword]
            if keyword not in record:
                report.add(
                    issue_code,
                    f'{file_id!r} is missing conditional DICOMDIR key '
                    f'{keyword}')
            elif _data_element(record, keyword).value != \
                    _data_element(instance, keyword).value:
                report.add(
                    f'{issue_code}-mismatch',
                    f'{file_id!r} DICOMDIR key {keyword} differs from '
                    'the referenced object')

    report.instance_count = len(referenced)
    report.referenced_files = tuple(referenced)
    report.sop_classes = tuple(sorted(sop_classes))

    referenced_paths = {Path(*item.split('\\')) for item in referenced}
    for candidate in root.rglob('*'):
        if not candidate.is_file() or candidate == dicomdir:
            continue
        relative = candidate.relative_to(root)
        if _is_part10(candidate) and relative not in referenced_paths:
            report.add(
                'fileset.unreferenced-file',
                f'DICOM file {relative} is not referenced by DICOMDIR', candidate)

    if graph_valid and paths_safe:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', UserWarning)
                loaded = FileSet()
                loaded.load(
                    dicomdir, include_orphans=False, raise_orphans=True)
            if len(loaded) != len(referenced):
                report.add(
                    'fileset.load-count',
                    f'pydicom loaded {len(loaded)} of {len(referenced)} instances')
        except Exception as exc:
            report.add('fileset.load', str(exc), dicomdir)
    return report


def _iter_sources(sources: Iterable[Union[Dataset, bytes, str, os.PathLike]]):
    for source in sources:
        if isinstance(source, (Dataset, bytes, bytearray)):
            yield source
            continue
        path = Path(source)
        if path.is_file():
            if path.name.upper() != 'DICOMDIR':
                yield path
            continue
        if path.is_dir():
            for candidate in sorted(item for item in path.rglob('*')
                                    if item.is_file()):
                if candidate.name.upper() != 'DICOMDIR' and _is_part10(candidate):
                    yield candidate
            continue
        raise FileSetError(f'input does not exist: {path}')


def _normalise_instance(source) -> Dataset:
    if isinstance(source, Dataset):
        dataset = copy.deepcopy(source)
    elif isinstance(source, (bytes, bytearray)):
        dataset = pydicom.dcmread(BytesIO(bytes(source)), force=False)
    else:
        dataset = pydicom.dcmread(source, force=False)
    validate_file_meta(dataset.file_meta, enforce_standard=True)
    syntax = UID(str(dataset.file_meta.TransferSyntaxUID))
    if syntax == ExplicitVRLittleEndian:
        return dataset
    if syntax != ImplicitVRLittleEndian:
        raise FileSetError(
            f'STD-GEN-CD cannot safely normalize transfer syntax {syntax}')

    dataset.file_meta.TransferSyntaxUID = ExplicitVRLittleEndian
    output = BytesIO()
    pydicom.dcmwrite(
        output, dataset, enforce_file_format=True,
        implicit_vr=False, little_endian=True)
    return pydicom.dcmread(BytesIO(output.getvalue()), force=False)


def build_fileset(
        sources: Sequence[Union[Dataset, bytes, str, os.PathLike]],
        output: Union[str, os.PathLike], *, file_set_id: str = 'CSCARE',
    file_set_uid: Optional[str] = None,
        profile: Union[str, MediaProfile] = STD_GEN_CD) -> FileSetReport:
    """Create a logical File-set using pydicom and validate the result."""
    selected = _profile(profile)
    if not _FILE_SET_ID.fullmatch(file_set_id):
        raise FileSetError(
            'File-set ID must be 0-16 uppercase letters, digits, or underscores')
    root = Path(output).resolve()
    if root.exists() and any(root.iterdir()):
        raise FileSetError(f'output directory is not empty: {root}')
    root.mkdir(parents=True, exist_ok=True)

    file_set = FileSet()
    file_set.ID = file_set_id
    if file_set_uid is not None:
        uid = UID(file_set_uid)
        if not uid.is_valid:
            raise FileSetError(f'invalid File-set UID {file_set_uid!r}')
        file_set.UID = uid
    sop_classes = set()
    count = 0
    for source in _iter_sources(sources):
        dataset = _normalise_instance(source)
        sop_classes.add(str(dataset.file_meta.MediaStorageSOPClassUID))
        file_instance = file_set.add(dataset)
        record = file_instance.node._record
        for record_type, keyword in selected.conditional_directory_keys:
            if str(record.DirectoryRecordType) != record_type:
                continue
            if keyword in dataset:
                element = _data_element(dataset, keyword)
                record.add(copy.deepcopy(element))
        count += 1
    if not count:
        raise FileSetError('no DICOM instances were supplied')
    file_set.write(root)
    report = inspect_fileset(
        root, profile=selected, declared_sop_classes=sop_classes)
    if not report.valid:
        detail = '; '.join(f'{issue.code}: {issue.message}'
                           for issue in report.issues)
        raise FileSetError(f'pydicom-built File-set failed validation: {detail}')
    return report


def _referenced_record(dataset: Dataset) -> Dataset:
    try:
        return next(record for record in dataset.DirectoryRecordSequence
                    if 'ReferencedFileID' in record)
    except (AttributeError, StopIteration) as exc:
        raise FileSetError('DICOMDIR has no referenced instance record') from exc


def _write_dicomdir(path: Path, dataset: Dataset) -> None:
    with warnings.catch_warnings():
        # Invalid CS values such as '..' are the intentional mutation.
        warnings.simplefilter('ignore', UserWarning)
        pydicom.dcmwrite(path, dataset, enforce_file_format=True)


def _mutate_dicomdir_dataset(dataset: Dataset, mutation: FileSetMutation,
                             value: Optional[str] = None) -> None:
    record = _referenced_record(dataset)
    if mutation is FileSetMutation.REFERENCED_FILE_ID:
        path = value or r'..\..\..\TARGET'
        record.ReferencedFileID = path.replace('/', '\\').split('\\')
    elif mutation is FileSetMutation.SOP_CLASS_REFERENCE:
        record.ReferencedSOPClassUIDInFile = (
            value or '1.2.840.10008.5.1.4.1.1.2')
    elif mutation is FileSetMutation.SOP_INSTANCE_REFERENCE:
        record.ReferencedSOPInstanceUIDInFile = value or '1.2.3.4.999'
    elif mutation is FileSetMutation.TRANSFER_SYNTAX_REFERENCE:
        record.ReferencedTransferSyntaxUIDInFile = (
            value or str(ImplicitVRLittleEndian))
    elif mutation is FileSetMutation.OFFSET_CYCLE:
        first = int(
            dataset.OffsetOfTheFirstDirectoryRecordOfTheRootDirectoryEntity)
        records = {int(item.seq_item_tell): item
                   for item in dataset.DirectoryRecordSequence}
        try:
            records[first].OffsetOfTheNextDirectoryRecord = first
        except KeyError as exc:
            raise FileSetError(f'root directory offset {first} is invalid') from exc
    elif mutation is FileSetMutation.OFFSET_MISSING_TARGET:
        first = int(
            dataset.OffsetOfTheFirstDirectoryRecordOfTheRootDirectoryEntity)
        records = {int(item.seq_item_tell): item
                   for item in dataset.DirectoryRecordSequence}
        records[first].OffsetOfTheNextDirectoryRecord = 0xFFFFFFF0
    elif mutation is FileSetMutation.ORPHAN_RECORD:
        series = next(
            item for item in dataset.DirectoryRecordSequence
            if getattr(item, 'DirectoryRecordType', None) == 'SERIES')
        series.OffsetOfReferencedLowerLevelDirectoryEntity = 0
    elif mutation is FileSetMutation.INACTIVE_RECORD:
        record.RecordInUseFlag = 0
    elif mutation is FileSetMutation.DICOMDIR_SOP_CLASS:
        dataset.file_meta.MediaStorageSOPClassUID = UID(
            value or '1.2.840.10008.1.3.11')
    elif mutation is FileSetMutation.FILE_SET_ID:
        # Same encoded length as the default CSCARE so record offsets remain
        # valid and the File-set ID character repertoire is the only defect.
        dataset.FileSetID = value or 'BAD ID'
    elif mutation is FileSetMutation.EMPTY_DIRECTORY:
        dataset.OffsetOfTheFirstDirectoryRecordOfTheRootDirectoryEntity = 0
        dataset.OffsetOfTheLastDirectoryRecordOfTheRootDirectoryEntity = 0
        dataset.DirectoryRecordSequence = []
    else:
        raise FileSetError(
            f'{mutation.value} is not a DICOMDIR-field mutation')


def _move_referenced_file(root: Path, dataset: Dataset,
                          components: Sequence[str]) -> None:
    record = _referenced_record(dataset)
    source = root.joinpath(*_components(record.ReferencedFileID))
    if not components or any(
            component in ('', '.', '..') or re.search(r'[\\/:\x00]', component)
            for component in components):
        raise FileSetError('physical File ID components must be relative basenames')
    destination = root.joinpath(*components)
    if not _inside(root, source) or not _inside(root, destination):
        raise FileSetError('physical File ID move escapes the File-set root')
    if destination.exists():
        raise FileSetError(f'physical File ID destination already exists: {destination}')
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(source, destination)
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        record.ReferencedFileID = list(components)


def _blank_directory_key(
        path: Path, dataset: Dataset, record: Dataset, keyword: str) -> None:
    element = _data_element(record, keyword)
    sequence = list(dataset.DirectoryRecordSequence)
    first_offset = sequence[0].seq_item_tell if sequence else None
    if first_offset is None or element.file_tell is None:
        raise FileSetError(f'cannot locate encoded directory key {keyword}')
    value_offset = int(first_offset) + int(element.file_tell)
    encoded = bytearray(path.read_bytes())
    value_length = struct.unpack_from('<H', encoded, value_offset - 2)[0]
    padding = b'\x00' if element.VR == 'UI' else b' '
    encoded[value_offset:value_offset + value_length] = padding * value_length
    path.write_bytes(encoded)


def _build_multi_instance_baseline(
        source_root: Path, source_dicomdir: Path, target_root: Path,
        topology: str, profile: MediaProfile) -> None:
    directory = pydicom.dcmread(source_dicomdir, force=False)
    source_record = _referenced_record(directory)
    source_path = source_root.joinpath(
        *_components(source_record.ReferencedFileID))
    source = pydicom.dcmread(source_path, force=False)
    first = copy.deepcopy(source)
    second = copy.deepcopy(source)
    seed = str(source.SOPInstanceUID)

    def uid(kind: str, index: int) -> str:
        return generate_uid(entropy_srcs=[seed, topology, kind, str(index)])

    for index, instance in enumerate((first, second), start=1):
        patient_index = index if topology == 'patient' else 1
        study_index = index if topology in {'patient', 'study'} else 1
        series_index = index if topology in {
            'patient', 'study', 'series'} else 1
        instance.PatientID = f'PATIENT{patient_index}'
        instance.PatientName = f'CSCARE^{patient_index}'
        instance.StudyInstanceUID = uid('study', study_index)
        instance.StudyID = f'STUDY{study_index}'
        instance.SeriesInstanceUID = uid('series', series_index)
        instance.SeriesNumber = str(series_index)
        instance.SOPInstanceUID = uid('instance', index)
        instance.file_meta.MediaStorageSOPInstanceUID = UID(
            str(instance.SOPInstanceUID))
        instance.InstanceNumber = str(index)

    build_fileset(
        [first, second], target_root,
        file_set_id=str(getattr(directory, 'FileSetID', '') or ''),
        file_set_uid=str(directory.file_meta.MediaStorageSOPInstanceUID),
        profile=profile)


def _build_descriptor_baseline(
        source_root: Path, target_root: Path) -> None:
    shutil.copytree(source_root, target_root)
    file_set = FileSet(target_root / 'DICOMDIR')
    file_set.descriptor_file_id = r'AA\README'
    file_set.write(use_existing=True)
    descriptor = target_root / 'AA' / 'README'
    descriptor.parent.mkdir(parents=True, exist_ok=True)
    descriptor.write_text('C-SCARE File-set descriptor\n', encoding='ascii')


def mutate_fileset(
        source: Union[str, os.PathLike], output: Union[str, os.PathLike],
        mutation: Union[str, FileSetMutation], *, value: Optional[str] = None,
        profile: Union[str, MediaProfile] = STD_GEN_CD) -> FileSetReport:
    """Copy a File-set and apply exactly one named logical-media mutation."""
    selected = _profile(profile)
    source_root, source_dicomdir = _root_and_dicomdir(source)
    if not source_dicomdir.is_file():
        raise FileSetError(f'no root DICOMDIR in {source_root}')
    baseline = inspect_fileset(source_root, profile=selected)
    if not baseline.valid:
        detail = '; '.join(
            f'{issue.code}: {issue.message}' for issue in baseline.issues)
        raise FileSetError(f'mutation source is not valid: {detail}')
    selected_mutation = FileSetMutation(mutation)
    target_root = Path(output).resolve()
    if target_root.exists():
        raise FileSetError(f'mutation output already exists: {target_root}')
    if _inside(source_root, target_root) or _inside(target_root, source_root):
        raise FileSetError('mutation source and output directories must not overlap')
    topology = {
        FileSetMutation.DUPLICATE_FILE_ID: 'image',
        FileSetMutation.DUPLICATE_PATIENT_ID: 'patient',
        FileSetMutation.DUPLICATE_STUDY_UID: 'study',
        FileSetMutation.DUPLICATE_SERIES_UID: 'series',
    }.get(selected_mutation)
    if topology:
        _build_multi_instance_baseline(
            source_root, source_dicomdir, target_root, topology, selected)
    elif selected_mutation in {
            FileSetMutation.DESCRIPTOR_FILE_ID,
            FileSetMutation.MISSING_DESCRIPTOR_FILE,
    }:
        _build_descriptor_baseline(source_root, target_root)
    else:
        shutil.copytree(source_root, target_root)

    dicomdir = target_root / 'DICOMDIR'
    dataset = pydicom.dcmread(dicomdir, force=False)
    record = _referenced_record(dataset)
    components = _components(record.ReferencedFileID)
    referenced_path = target_root.joinpath(*components)

    if selected_mutation is FileSetMutation.MISSING_FILE:
        if not referenced_path.is_file():
            raise FileSetError(f'referenced file is already missing: {referenced_path}')
        referenced_path.unlink()
    elif selected_mutation is FileSetMutation.UNREFERENCED_FILE:
        destination = target_root / 'ORPHAN00'
        suffix = 0
        while destination.exists():
            suffix += 1
            destination = target_root / f'ORPHAN{suffix:02d}'
        shutil.copy2(referenced_path, destination)
    elif selected_mutation is FileSetMutation.CORRUPT_FILE:
        referenced_path.write_bytes(b'NOT_A_DICOM_FILE')
    elif selected_mutation is FileSetMutation.PROFILE_TRANSFER_SYNTAX:
        instance = pydicom.dcmread(referenced_path, force=False)
        instance.file_meta.TransferSyntaxUID = ImplicitVRLittleEndian
        pydicom.dcmwrite(
            referenced_path, instance, enforce_file_format=True,
            implicit_vr=True, little_endian=True)
        record.ReferencedTransferSyntaxUIDInFile = ImplicitVRLittleEndian
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation in {
            FileSetMutation.MEMBER_META_SOP_CLASS,
            FileSetMutation.MEMBER_META_SOP_INSTANCE,
    }:
        carrier = Carrier.from_file(referenced_path)
        edit = carrier.edit()
        if selected_mutation is FileSetMutation.MEMBER_META_SOP_CLASS:
            value = '1.2.840.10008.5.1.4.1.1.2'
            edit.set_file_meta(
                0x00020002, 'UI', value, 'media_storage_sop_class_uid')
            record.ReferencedSOPClassUIDInFile = value
        else:
            value = '1.2.3.4.999'
            edit.set_file_meta(
                0x00020003, 'UI', value, 'media_storage_sop_instance_uid')
            record.ReferencedSOPInstanceUIDInFile = value
        referenced_path.write_bytes(edit.to_part10())
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation in {
            FileSetMutation.PROFILE_IMAGE_TYPE_KEY,
            FileSetMutation.PROFILE_REFERENCED_IMAGE_KEY,
    }:
        instance = pydicom.dcmread(referenced_path, force=False)
        if selected_mutation is FileSetMutation.PROFILE_IMAGE_TYPE_KEY:
            instance.ImageType = ['DERIVED', 'SECONDARY']
        else:
            reference = Dataset()
            reference.ReferencedSOPClassUID = instance.SOPClassUID
            reference.ReferencedSOPInstanceUID = instance.SOPInstanceUID
            instance.ReferencedImageSequence = [reference]
        pydicom.dcmwrite(referenced_path, instance, enforce_file_format=True)
    elif selected_mutation is FileSetMutation.DUPLICATE_FILE_ID:
        records = [item for item in dataset.DirectoryRecordSequence
                   if 'ReferencedFileID' in item]
        if len(records) < 2:
            raise FileSetError('duplicate File ID mutation needs two records')
        original, duplicate = records[:2]
        duplicate_path = target_root.joinpath(
            *_components(duplicate.ReferencedFileID))
        for keyword in (
                'ReferencedFileID',
                'ReferencedSOPClassUIDInFile',
                'ReferencedSOPInstanceUIDInFile',
                'ReferencedTransferSyntaxUIDInFile'):
            duplicate.data_element(keyword).value = copy.deepcopy(
                original.data_element(keyword).value)
        duplicate_path.unlink()
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.RECORD_TYPE:
        record.DirectoryRecordType = value or 'SR DOCUMENT'
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.DIRECTORY_KEY:
        try:
            record_type, keyword = (value or 'IMAGE:InstanceNumber').split(
                ':', 1)
            target_record = next(
                item for item in dataset.DirectoryRecordSequence
                if str(item.DirectoryRecordType) == record_type)
            if keyword not in target_record:
                raise KeyError(keyword)
        except (KeyError, StopIteration, ValueError) as exc:
            raise FileSetError(
                f'cannot remove directory key {value!r}') from exc
        _blank_directory_key(dicomdir, dataset, target_record, keyword)
    elif selected_mutation in {
            FileSetMutation.DUPLICATE_PATIENT_ID,
            FileSetMutation.DUPLICATE_STUDY_UID,
            FileSetMutation.DUPLICATE_SERIES_UID,
    }:
        record_type, keyword = {
            FileSetMutation.DUPLICATE_PATIENT_ID:
                ('PATIENT', 'PatientID'),
            FileSetMutation.DUPLICATE_STUDY_UID:
                ('STUDY', 'StudyInstanceUID'),
            FileSetMutation.DUPLICATE_SERIES_UID:
                ('SERIES', 'SeriesInstanceUID'),
        }[selected_mutation]
        records = [item for item in dataset.DirectoryRecordSequence
                   if str(item.DirectoryRecordType) == record_type]
        if len(records) < 2:
            raise FileSetError(
                f'{selected_mutation.value} needs two {record_type} records')
        records[1].data_element(keyword).value = copy.deepcopy(
            records[0].data_element(keyword).value)
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.FILE_SET_CONSISTENCY:
        dataset.FileSetConsistencyFlag = 0xFFFF
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.DICOMDIR_SOP_INSTANCE:
        current = str(dataset.file_meta.MediaStorageSOPInstanceUID)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            dataset.file_meta.MediaStorageSOPInstanceUID = UID(
                f'X{current[1:]}')
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.DICOMDIR_META_VERSION:
        dataset.file_meta.FileMetaInformationVersion = b'\x00\x00'
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.DESCRIPTOR_FILE_ID:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            dataset.FileSetDescriptorFileID = ['..', 'README']
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.MISSING_DESCRIPTOR_FILE:
        (target_root / 'AA' / 'README').unlink()
    elif selected_mutation is FileSetMutation.FILE_ID_COMPONENT:
        component = value or 'TOOLONG09'
        _move_referenced_file(target_root, dataset, (component,))
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.FILE_ID_DEPTH:
        components = tuple(
            f'DEPTH{index:03d}' for index in range(1, 10))
        _move_referenced_file(target_root, dataset, components)
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.DICOMDIR_TRANSFER_SYNTAX:
        shutil.rmtree(target_root)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            FileSet(source_dicomdir).copy(
                target_root, force_implicit=True)
    elif selected_mutation is FileSetMutation.ROOT_FIRST_OFFSET:
        dataset.OffsetOfTheFirstDirectoryRecordOfTheRootDirectoryEntity = \
            0xFFFFFFF0
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.ROOT_LAST_OFFSET:
        dataset.OffsetOfTheLastDirectoryRecordOfTheRootDirectoryEntity = \
            0xFFFFFFF0
        _write_dicomdir(dicomdir, dataset)
    elif selected_mutation is FileSetMutation.MISSING_DICOMDIR:
        dicomdir.unlink()
    elif selected_mutation is FileSetMutation.MISPLACED_DICOMDIR:
        misplaced = target_root / 'NESTED' / 'DICOMDIR'
        misplaced.parent.mkdir()
        shutil.move(dicomdir, misplaced)
    elif selected_mutation is FileSetMutation.CORRUPT_DICOMDIR:
        dicomdir.write_bytes(b'NOT_A_DICOMDIR')
    elif selected_mutation is FileSetMutation.DUPLICATE_DICOMDIR:
        duplicate = target_root / 'DUPLICAT' / 'DICOMDIR'
        duplicate.parent.mkdir(parents=True)
        shutil.copy2(dicomdir, duplicate)
    else:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            _mutate_dicomdir_dataset(dataset, selected_mutation, value)
            _write_dicomdir(dicomdir, dataset)

    report = inspect_fileset(target_root, profile=selected)
    expected = _MUTATION_ISSUE[selected_mutation]
    if expected not in {issue.code for issue in report.issues}:
        raise FileSetError(
            f'{selected_mutation.value} did not produce expected issue {expected}')
    return report


@lru_cache(maxsize=1)
def _valid_dicomdir_baseline() -> bytes:
    from .file import secondary_capture_carrier

    with TemporaryDirectory(prefix='c_scare_fileset_') as directory:
        root = Path(directory) / 'media'
        build_fileset(
            [secondary_capture_carrier()], root,
            file_set_uid='1.2.826.0.1.3680043.10.1337.9001')
        return (root / 'DICOMDIR').read_bytes()


def build_dicomdir_traversal_payload(referenced_file_id: str) -> bytes:
    """Return a valid pydicom DICOMDIR with one malicious File ID.

    The referenced IMAGE record is the last sequence item, so changing its
    value length cannot move any record start offset. All hierarchy pointers
    remain those calculated by :class:`pydicom.fileset.FileSet`.
    """
    dataset = pydicom.dcmread(BytesIO(_valid_dicomdir_baseline()), force=False)
    output = BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        _mutate_dicomdir_dataset(
            dataset, FileSetMutation.REFERENCED_FILE_ID,
            referenced_file_id)
        pydicom.dcmwrite(output, dataset, enforce_file_format=True)
    return output.getvalue()