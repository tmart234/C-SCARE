# SPDX-License-Identifier: GPL-2.0-only
from dataclasses import dataclass
from typing import Any, Dict, Generator, List, Optional, Tuple, Union
import base64
import io
import random
import struct
import os
import zipfile
import zlib

from ..element import Element, Dataset, Tag, VR
from .. import wire
from .. import attacks_data
from ..corruptor import Corruptor, Override, Injection, InjectionPoint
from ..pixel import EncapsulatedPixelData, Fragment
from ..file import (
    CARRIER_UID_ROOT,
    DICM_PREFIX,
    EXPLICIT_VR_LE_UID,
    FILE_META_VERSION,
    IMPLEMENTATION_CLASS_UID,
    PART10_PREAMBLE_LEN,
    DicomFile,
    minimal_dataset,
    part10_file,
    secondary_capture_carrier,
    standard_file_meta,
)
from ..fileset import FileSetMutation, build_dicomdir_traversal_payload
from ..monitor import ProtocolMonitor
from ..results import AttackResult, AttackVerdict
from ..transport import REGION_DATA_SET, REGION_WHOLE_FILE
from ..polyglot import (
    ELF_HEADER_LEN, ELF_PHDR_LEN, ELF_TYPE_DYN, ELF_TYPE_EXEC, FILE_ALIGNMENT,
    align_up, dos_header, dos_stub, elf_fragments, elf_header, elf_image,
    embed_in_carrier, filler, inspect_carrier, macho_header, macho_image,
    pe_fragments, pe_headers_len, pe_image, shannon_entropy,
)

# Scapy imports - may not be available in all environments
try:
    from ..scapy_dicom import (
        DICOM, A_ASSOCIATE_RQ, A_ASSOCIATE_AC, A_ASSOCIATE_RJ,
        P_DATA_TF, A_RELEASE_RQ, A_RELEASE_RP, A_ABORT,
        C_ECHO_RQ, C_ECHO_RSP, C_STORE_RQ, C_FIND_RQ, C_MOVE_RQ,
        N_CREATE_RQ, N_SET_RQ, N_ACTION_RQ, N_GET_RQ, N_DELETE_RQ,
        N_EVENT_REPORT_RQ,
        PresentationDataValueItem,
        DICOMVariableItem, DICOMApplicationContext, DICOMUserInformation,
        DICOMPresentationContextRQ, DICOMAbstractSyntax, DICOMTransferSyntax,
        DICOMMaximumLength, DICOMImplementationClassUID,
        build_presentation_context_rq, build_user_information,
        DEFAULT_TRANSFER_SYNTAX_UID, VERIFICATION_SOP_CLASS_UID,
        IMPLICIT_VR_LITTLE_ENDIAN_UID, EXPLICIT_VR_LITTLE_ENDIAN_UID,
        CT_IMAGE_STORAGE_SOP_CLASS_UID, IMPLEMENTATION_CLASS_UID,
        MR_IMAGE_STORAGE_SOP_CLASS_UID, SECONDARY_CAPTURE_SOP_CLASS_UID,
        MODALITY_WORKLIST_FIND_SOP_CLASS_UID,
        MPPS_SOP_CLASS_UID, STORAGE_COMMITMENT_SOP_CLASS_UID,
        STORAGE_COMMITMENT_SOP_INSTANCE_UID,
        raw_ae_title, raw_item, raw_presentation_context,
        raw_user_information, raw_associate_rq_with_items,
        raw_associate_rq, raw_release_rq,
        _uid_to_bytes,
    )
    SCAPY_DICOM_AVAILABLE = True
except Exception:
    SCAPY_DICOM_AVAILABLE = False
    DEFAULT_TRANSFER_SYNTAX_UID = '1.2.840.10008.1.2'
    IMPLICIT_VR_LITTLE_ENDIAN_UID = '1.2.840.10008.1.2'
    EXPLICIT_VR_LITTLE_ENDIAN_UID = '1.2.840.10008.1.2.1'
    VERIFICATION_SOP_CLASS_UID = '1.2.840.10008.1.1'
    CT_IMAGE_STORAGE_SOP_CLASS_UID = '1.2.840.10008.5.1.4.1.1.2'
    MR_IMAGE_STORAGE_SOP_CLASS_UID = '1.2.840.10008.5.1.4.1.1.4'
    SECONDARY_CAPTURE_SOP_CLASS_UID = '1.2.840.10008.5.1.4.1.1.7'
    MODALITY_WORKLIST_FIND_SOP_CLASS_UID = '1.2.840.10008.5.1.4.31'
    IMPLEMENTATION_CLASS_UID = '1.2.3.4.5.6.7.8.9'

try:
    from scapy.compat import raw
    from scapy.packet import fuzz, Packet
    from scapy.volatile import RandByte, RandShort, RandInt, RandString
    SCAPY_PACKET_AVAILABLE = True
except Exception:
    SCAPY_PACKET_AVAILABLE = False
    raw = bytes
    def fuzz(pkt): return pkt

SCAPY_AVAILABLE = SCAPY_DICOM_AVAILABLE and SCAPY_PACKET_AVAILABLE

# Placeholder SOP Instance UID reused across attack payloads (never delivered
# as-is to a target; each delivery site may override it).
DEFAULT_SOP_INSTANCE_UID = '1.2.3.4.5'

__all__ = [
    'A_ABORT',
    'A_ASSOCIATE_AC',
    'A_ASSOCIATE_RJ',
    'A_ASSOCIATE_RQ',
    'A_RELEASE_RP',
    'A_RELEASE_RQ',
    'Any',
    'AttackResult',
    'AttackVerdict',
    'CARRIER_UID_ROOT',
    'CT_IMAGE_STORAGE_SOP_CLASS_UID',
    'C_ECHO_RQ',
    'C_ECHO_RSP',
    'C_FIND_RQ',
    'C_MOVE_RQ',
    'C_STORE_RQ',
    'Corruptor',
    'DEFAULT_SOP_INSTANCE_UID',
    'DEFAULT_TRANSFER_SYNTAX_UID',
    'DICM_PREFIX',
    'DICOM',
    'DICOMAbstractSyntax',
    'DICOMApplicationContext',
    'DICOMImplementationClassUID',
    'DICOMMaximumLength',
    'DICOMPresentationContextRQ',
    'DICOMTransferSyntax',
    'DICOMUserInformation',
    'DICOMVariableItem',
    'Dataset',
    'DicomFile',
    'Dict',
    'ELF_HEADER_LEN',
    'ELF_PHDR_LEN',
    'ELF_TYPE_DYN',
    'ELF_TYPE_EXEC',
    'EXPLICIT_VR_LE_UID',
    'EXPLICIT_VR_LITTLE_ENDIAN_UID',
    'Element',
    'EncapsulatedPixelData',
    'FILE_ALIGNMENT',
    'FILE_META_VERSION',
    'FileSetMutation',
    'Fragment',
    'Generator',
    'IMPLEMENTATION_CLASS_UID',
    'IMPLICIT_VR_LITTLE_ENDIAN_UID',
    'Injection',
    'InjectionPoint',
    'List',
    'MODALITY_WORKLIST_FIND_SOP_CLASS_UID',
    'MPPS_SOP_CLASS_UID',
    'MR_IMAGE_STORAGE_SOP_CLASS_UID',
    'N_ACTION_RQ',
    'N_CREATE_RQ',
    'N_DELETE_RQ',
    'N_EVENT_REPORT_RQ',
    'N_GET_RQ',
    'N_SET_RQ',
    'Optional',
    'Override',
    'PART10_PREAMBLE_LEN',
    'P_DATA_TF',
    'Packet',
    'PresentationDataValueItem',
    'ProtocolMonitor',
    'REGION_DATA_SET',
    'REGION_WHOLE_FILE',
    'RandByte',
    'RandInt',
    'RandShort',
    'RandString',
    'SCAPY_AVAILABLE',
    'SCAPY_DICOM_AVAILABLE',
    'SCAPY_PACKET_AVAILABLE',
    'SECONDARY_CAPTURE_SOP_CLASS_UID',
    'STORAGE_COMMITMENT_SOP_CLASS_UID',
    'STORAGE_COMMITMENT_SOP_INSTANCE_UID',
    'Tag',
    'Tuple',
    'Union',
    'VERIFICATION_SOP_CLASS_UID',
    'VR',
    '_uid_to_bytes',
    'align_up',
    'attacks_data',
    'base64',
    'build_dicomdir_traversal_payload',
    'build_presentation_context_rq',
    'build_user_information',
    'dataclass',
    'dos_header',
    'dos_stub',
    'elf_fragments',
    'elf_header',
    'elf_image',
    'embed_in_carrier',
    'filler',
    'fuzz',
    'inspect_carrier',
    'io',
    'macho_header',
    'macho_image',
    'minimal_dataset',
    'os',
    'part10_file',
    'pe_fragments',
    'pe_headers_len',
    'pe_image',
    'random',
    'raw',
    'raw_ae_title',
    'raw_associate_rq',
    'raw_associate_rq_with_items',
    'raw_item',
    'raw_presentation_context',
    'raw_release_rq',
    'raw_user_information',
    'secondary_capture_carrier',
    'shannon_entropy',
    'standard_file_meta',
    'struct',
    'wire',
    'zipfile',
    'zlib',
]
