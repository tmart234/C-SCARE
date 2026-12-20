# SPDX-License-Identifier: GPL-2.0-only
from ._common import *

# =============================================================================
# File-set Attacks - multi-file PS3.10/PS3.11 media recipes
# =============================================================================

@dataclass(frozen=True)
class FileSetAttack:
    """A recipe materialized by ``c-scare media attacks``.

    File-set attacks are directory trees, not byte strings, so they do not use
    :class:`AttackResult` and are not routed through C-STORE or raw-PDU DAST.
    """

    name: str
    mutation: FileSetMutation
    description: str
    expected_issue: str
    value: Optional[str] = None
    reference: str = 'DICOM PS3.10 Sections 8.1-8.6'


class FileSetAttacks:
    """Named logical-media attacks built from a valid pydicom File-set."""

    _CASES = (
        FileSetAttack(
            'fileset_path_escape_relative',
            FileSetMutation.REFERENCED_FILE_ID,
            'Referenced File ID escapes above the File-set root',
            'fileset.path-escape', r'..\..\..\TARGET'),
        FileSetAttack(
            'fileset_path_escape_posix',
            FileSetMutation.REFERENCED_FILE_ID,
            'Referenced File ID targets a POSIX system path',
            'fileset.path-escape', r'..\..\..\etc\passwd'),
        FileSetAttack(
            'fileset_path_escape_windows',
            FileSetMutation.REFERENCED_FILE_ID,
            'Referenced File ID targets a Windows temporary path',
            'fileset.path-escape',
            r'..\..\..\Windows\Temp\CSCARE'),
        FileSetAttack(
            'fileset_file_id_component_too_long',
            FileSetMutation.FILE_ID_COMPONENT,
            'File ID component exceeds the eight-character limit',
            'fileset.file-id-character', 'TOOLONG09'),
        FileSetAttack(
            'fileset_file_id_invalid_character',
            FileSetMutation.FILE_ID_COMPONENT,
            'File ID component contains a prohibited hyphen',
            'fileset.file-id-character', 'BAD-NAME'),
        FileSetAttack(
            'fileset_file_id_too_deep',
            FileSetMutation.FILE_ID_DEPTH,
            'File ID contains nine components instead of at most eight',
            'fileset.file-id-depth'),
        FileSetAttack(
            'fileset_duplicate_referenced_file_id',
            FileSetMutation.DUPLICATE_FILE_ID,
            'Two IMAGE records reference the same File ID',
            'fileset.duplicate-file-id',
            reference='DICOM PS3.3 Section F.2.1'),
        FileSetAttack(
            'fileset_descriptor_path_escape',
            FileSetMutation.DESCRIPTOR_FILE_ID,
            'File-set Descriptor File ID escapes above the File-set root',
            'fileset.descriptor-path-escape',
            reference='DICOM PS3.3 Table F.3-2'),
        FileSetAttack(
            'fileset_missing_descriptor_file',
            FileSetMutation.MISSING_DESCRIPTOR_FILE,
            'DICOMDIR references an absent File-set Descriptor File',
            'fileset.descriptor-missing-file',
            reference='DICOM PS3.3 Table F.3-2'),
        FileSetAttack(
            'fileset_missing_referenced_file',
            FileSetMutation.MISSING_FILE,
            'DICOMDIR references an instance absent from the File-set',
            'fileset.missing-file'),
        FileSetAttack(
            'fileset_unreferenced_dicom_file',
            FileSetMutation.UNREFERENCED_FILE,
            'File-set contains a DICOM SOP Instance absent from DICOMDIR',
            'fileset.unreferenced-file'),
        FileSetAttack(
            'fileset_corrupt_referenced_file',
            FileSetMutation.CORRUPT_FILE,
            'Referenced member is not a parseable DICOM file',
            'fileset.instance-parse'),
        FileSetAttack(
            'fileset_record_type_confusion',
            FileSetMutation.RECORD_TYPE,
            'IMAGE SOP Instance is mislabeled as an SR DOCUMENT record',
            'fileset.record-type',
            reference='DICOM PS3.3 Sections F.4-F.5'),
        FileSetAttack(
            'fileset_missing_patient_id_key',
            FileSetMutation.DIRECTORY_KEY,
            'PATIENT record has an empty Type 1 Patient ID key',
            'fileset.directory-key', 'PATIENT:PatientID',
            reference='DICOM PS3.3 Table F.5-1'),
        FileSetAttack(
            'fileset_missing_study_instance_uid_key',
            FileSetMutation.DIRECTORY_KEY,
            'STUDY record has an empty Type 1 Study Instance UID key',
            'fileset.directory-key', 'STUDY:StudyInstanceUID',
            reference='DICOM PS3.3 Table F.5-2'),
        FileSetAttack(
            'fileset_missing_series_instance_uid_key',
            FileSetMutation.DIRECTORY_KEY,
            'SERIES record has an empty Type 1 Series Instance UID key',
            'fileset.directory-key', 'SERIES:SeriesInstanceUID',
            reference='DICOM PS3.3 Table F.5-3'),
        FileSetAttack(
            'fileset_missing_instance_number_key',
            FileSetMutation.DIRECTORY_KEY,
            'IMAGE record has an empty Type 1 Instance Number key',
            'fileset.directory-key', 'IMAGE:InstanceNumber',
            reference='DICOM PS3.3 Table F.5-4'),
        FileSetAttack(
            'fileset_duplicate_patient_id',
            FileSetMutation.DUPLICATE_PATIENT_ID,
            'Two PATIENT records use the same Patient ID',
            'fileset.patient-id',
            reference='DICOM PS3.3 Section F.5.1'),
        FileSetAttack(
            'fileset_duplicate_study_instance_uid',
            FileSetMutation.DUPLICATE_STUDY_UID,
            'Two STUDY records use the same Study Instance UID',
            'fileset.study-uid',
            reference='DICOM PS3.3 Section F.5.2'),
        FileSetAttack(
            'fileset_duplicate_series_instance_uid',
            FileSetMutation.DUPLICATE_SERIES_UID,
            'Two SERIES records use the same Series Instance UID',
            'fileset.series-uid',
            reference='DICOM PS3.3 Section F.5.3'),
        FileSetAttack(
            'fileset_sop_class_reference_mismatch',
            FileSetMutation.SOP_CLASS_REFERENCE,
            'Directory record SOP Class differs from the referenced file',
            'fileset.sop-class-mismatch'),
        FileSetAttack(
            'fileset_sop_instance_reference_mismatch',
            FileSetMutation.SOP_INSTANCE_REFERENCE,
            'Directory record SOP Instance differs from the referenced file',
            'fileset.sop-instance-mismatch'),
        FileSetAttack(
            'fileset_transfer_syntax_reference_mismatch',
            FileSetMutation.TRANSFER_SYNTAX_REFERENCE,
            'Directory record Transfer Syntax differs from the referenced file',
            'fileset.transfer-syntax-mismatch'),
        FileSetAttack(
            'fileset_profile_transfer_syntax_violation',
            FileSetMutation.PROFILE_TRANSFER_SYNTAX,
            'File and directory agree on a syntax forbidden by STD-GEN-CD',
            'profile.transfer-syntax',
            reference='DICOM PS3.11 Table D.3-1'),
        FileSetAttack(
            'fileset_member_meta_sop_class_mismatch',
            FileSetMutation.MEMBER_META_SOP_CLASS,
            'Member File Meta SOP Class differs from the member Data Set',
            'fileset.member-sop-class',
            reference='DICOM PS3.10 Table 7.1-1'),
        FileSetAttack(
            'fileset_member_meta_sop_instance_mismatch',
            FileSetMutation.MEMBER_META_SOP_INSTANCE,
            'Member File Meta SOP Instance differs from the member Data Set',
            'fileset.member-sop-instance',
            reference='DICOM PS3.10 Table 7.1-1'),
        FileSetAttack(
            'fileset_missing_image_type_directory_key',
            FileSetMutation.PROFILE_IMAGE_TYPE_KEY,
            'Referenced image has Image Type but its DICOMDIR record does not',
            'profile.image-type-key',
            reference='DICOM PS3.11 Table D.3-2'),
        FileSetAttack(
            'fileset_missing_referenced_image_directory_key',
            FileSetMutation.PROFILE_REFERENCED_IMAGE_KEY,
            'Referenced image has a Referenced Image Sequence but its '
            'DICOMDIR record does not',
            'profile.referenced-image-key',
            reference='DICOM PS3.11 Table D.3-2'),
        FileSetAttack(
            'fileset_forbidden_consistency_flag',
            FileSetMutation.FILE_SET_CONSISTENCY,
            'File-set Consistency Flag uses the retired forbidden FFFF value',
            'fileset.consistency-flag',
            reference='DICOM PS3.3 Table F.3-3'),
        FileSetAttack(
            'fileset_offset_cycle',
            FileSetMutation.OFFSET_CYCLE,
            'Directory record next-offset points back to itself',
            'fileset.offset-cycle'),
        FileSetAttack(
            'fileset_offset_missing_target',
            FileSetMutation.OFFSET_MISSING_TARGET,
            'Directory record points to an offset with no sequence item',
            'fileset.offset-target'),
        FileSetAttack(
            'fileset_invalid_root_first_offset',
            FileSetMutation.ROOT_FIRST_OFFSET,
            'Root Directory Entity first offset has no sequence item',
            'fileset.offset-root',
            reference='DICOM PS3.3 Table F.3-3'),
        FileSetAttack(
            'fileset_invalid_root_last_offset',
            FileSetMutation.ROOT_LAST_OFFSET,
            'Root Directory Entity last offset has no sequence item',
            'fileset.offset-root',
            reference='DICOM PS3.3 Table F.3-3'),
        FileSetAttack(
            'fileset_orphan_record',
            FileSetMutation.ORPHAN_RECORD,
            'A valid directory record is unreachable from the root hierarchy',
            'fileset.orphan-record'),
        FileSetAttack(
            'fileset_inactive_referenced_record',
            FileSetMutation.INACTIVE_RECORD,
            'Referenced IMAGE record is linked but marked not in use',
            'fileset.record-in-use'),
        FileSetAttack(
            'fileset_dicomdir_sop_class_mismatch',
            FileSetMutation.DICOMDIR_SOP_CLASS,
            'DICOMDIR File Meta claims a non-directory SOP Class',
            'fileset.dicomdir-sop-class'),
        FileSetAttack(
            'fileset_invalid_file_set_uid',
            FileSetMutation.DICOMDIR_SOP_INSTANCE,
            'DICOMDIR File Meta contains an invalid File-set UID',
            'fileset.dicomdir-sop-instance',
            reference='DICOM PS3.10 Section 8.6'),
        FileSetAttack(
            'fileset_invalid_dicomdir_meta_version',
            FileSetMutation.DICOMDIR_META_VERSION,
            'DICOMDIR File Meta Information does not indicate version 1',
            'fileset.dicomdir-meta-version',
            reference='DICOM PS3.10 Table 7.1-1'),
        FileSetAttack(
            'fileset_implicit_vr_dicomdir',
            FileSetMutation.DICOMDIR_TRANSFER_SYNTAX,
            'DICOMDIR uses Implicit VR rather than required Explicit VR LE',
            'fileset.dicomdir-transfer-syntax'),
        FileSetAttack(
            'fileset_invalid_file_set_id',
            FileSetMutation.FILE_SET_ID,
            'File-set ID uses characters outside the PS3.10 repertoire',
            'fileset.id'),
        FileSetAttack(
            'fileset_missing_dicomdir',
            FileSetMutation.MISSING_DICOMDIR,
            'File-set has no DICOMDIR member',
            'fileset.dicomdir',
            reference='DICOM PS3.10 Section 8.6'),
        FileSetAttack(
            'fileset_misplaced_dicomdir',
            FileSetMutation.MISPLACED_DICOMDIR,
            'DICOMDIR exists below the File-set root instead of at the root',
            'fileset.dicomdir',
            reference='DICOM PS3.11 Section D.3.3'),
        FileSetAttack(
            'fileset_corrupt_dicomdir',
            FileSetMutation.CORRUPT_DICOMDIR,
            'DICOMDIR is not a parseable DICOM File',
            'fileset.dicomdir-parse',
            reference='DICOM PS3.10 Section 8.6'),
        FileSetAttack(
            'fileset_empty_directory',
            FileSetMutation.EMPTY_DIRECTORY,
            'STD-GEN-CD DICOMDIR contains no directory records',
            'fileset.empty-directory'),
        FileSetAttack(
            'fileset_duplicate_dicomdir',
            FileSetMutation.DUPLICATE_DICOMDIR,
            'File-set contains a second nested DICOMDIR file',
            'fileset.dicomdir-count'),
    )

    @classmethod
    def all(cls) -> Generator[FileSetAttack, None, None]:
        yield from cls._CASES
