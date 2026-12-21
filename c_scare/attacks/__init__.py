# SPDX-License-Identifier: GPL-2.0-only
"""
C-SCARE Attack Catalog - static DICOM security test payloads

This module is a STATIC CATALOG of hand-built malformed DICOM payloads. It
is not a fuzzing engine: there is no mutation loop and no coverage feedback.
The catalog has two roles in C-SCARE:
  * Black-box DAST  - deliver payloads live at a target and watch for
                      anomalies (see c_scare.deliver / runner).
  * Grey-box seeds  - write payloads to disk as the initial corpus for
                      AFL++ / AFLNet, which own the actual mutation loop.

Pre-built attack patterns derived from:
1. DICOM protocol specification edge cases
2. Real-world CVEs (2019-2026)
3. Fuzzer test cases

Attack Categories:
    ParserAttacks      - Target DICOM file/dataset parsers
    ProtocolAttacks    - Target network stack (PDUs, associations)
    MemoryAttacks      - Buffer overflows, allocation exhaustion
    LogicAttacks       - Semantic confusion, state violations
    StorageSCPAbuseAttacks - Unauthenticated C-STORE import/storage abuse
    CommandInjectionAttacks - Shell injection via storescp exec placeholders
    PathTraversalAttacks - Directory traversal in stored DICOM filenames
    StateMachineAttacks - DICOM state machine (Sta1-Sta13) violations
    CVEAttacks         - CVE-specific reproductions

CVE coverage is tagged at two fidelity levels in each payload's metadata:

  metadata['cve']         - a targeted reproduction / probe of a specific CVE.
  metadata['cve_related'] - a generic bug-class payload *inspired by* a CVE but
                            not claiming to reproduce it (e.g. a static buffer
                            cannot reproduce a heap use-after-free); these also
                            carry metadata['bug_class'].

Targeted (metadata['cve']):
    CVE-2019-11687  - Executable embedding (PEDICOM/ELFDICOM/Mach-O/TIFF
                      polyglots) across all five Part-10 safe zones; see
                      c_scare.polyglot for the PE synthesis, zone enumeration
                      and dual-pipeline validation behind these payloads
    CVE-2022-2119   - SCP path traversal in stored DICOM filenames
    CVE-2022-2120   - SCU path traversal (same payload, RawSCP delivery)
    CVE-2023-32135  - Use-After-Free trigger in DCM parsing (structural seed)
    CVE-2024-24793  - Use-After-Free trigger in File Meta Info (structural seed)
    CVE-2024-24794  - Use-After-Free trigger in Sequence parsing (structural seed)
    CVE-2024-33606  - SSRF via URI Value Representation
    CVE-2024-34509  - dcmdata segfault via invalid DIMSE message (black-box analogue)
    CVE-2026-5663   - OS command injection via storescp exec placeholders
    CVE-2026-50003  - C-GET bit-preserving storage path traversal
    CVE-2026-50254  - storescp association-request memory leak
    CVE-2026-35505  - association-request memory leak in single-process SCPs
    CVE-2026-52868  - worklist per-AE storage path traversal
    CVE-2026-44628  - worklist crafted-query type confusion crash
    CVE-2015-8979   - DCMTK dcmnet/DUL string-handling overflow on the wire
                      (lineage: CVE-2019-1010228, CVE-2021-41689)
    CVE-2022-2121   - DCMTK NULL pointer dereference parsing a malformed file
    CVE-2024-47796  - DCMTK determineMinMax improper array index -> OOB write
    CVE-2025-14607  - DCMTK DcmByteString::makeDicomByteString memory corruption
    CVE-2021-41687  - DCMTK dcmqrdb: Study Root C-FIND placing supported keys
                      ahead of an invalid QueryRetrieveLevel (0008,0052)
    CVE-2021-41688  - DCMTK dcmqrdb: Study Root C-MOVE with an invalid
                      QueryRetrieveLevel after supported keys
    CVE-2021-41690  - DCMTK dcmqrdb: Study Root C-FIND hierarchy mismatch
                      (STUDY QueryRetrieveLevel with SERIES/IMAGE unique keys)
    CVE-2024-34508  - DCMTK dcmdata: corrupted DIMSE command elements
                      (dimcmd.cc getString) in an associated C-STORE-RQ
    CVE-2025-14841  - DCMTK dcmqrdb: non-string QueryRetrieveLevel (VR US)
                      in a Study Root C-FIND identifier
    CVE-2026-44031  - DCMTK: deep sequence nesting past
                      DCMTK_MAX_SEQUENCE_NESTING (default 64)
    CVE-2025-2357   - DCMTK dcmjpls/CharLS: JPEG-LS codestream truncated
                      mid-SOF55 marker
    CVE-2025-25474  - DCMTK dcmimgle: BitsStored=16 with BitsAllocated=8
                      on the input pixel conversion path
    CVE-2025-25475  - DCMTK dcrleccd: encapsulated RLE header declaring
                      0xFFFFFFFF stripes in a tiny fragment
    CVE-2025-9732   - DCMTK diybrpxt: YBR_FULL PlanarConfiguration=1
                      geometry vs undersized pixel data
    CVE-2026-10194  - DCMTK dcmqrdb quota eviction: deleteOldestImages
                      RequiredSize exceeding the StudyArray capacity
    CVE-2026-133168 - DCMTK dcmjpeg: togglePlanarConfiguration8/16 computes
                      the row stride as r*rows where r*columns is required,
                      overflowing the pixel buffer on non-square color-by-plane
                      true-lossless frames
    CVE-2026-125130 - DCMTK storage service: unauthenticated N-DELETE
                      (no authorization check since >= 3.5.4)
    CVE-2026-125131 - DCMTK: duplicate User-Identity sub-items in one
                      A-ASSOCIATE-RQ -> pre-association memory leak
    CVE-2024-52333  - DCMTK determineMinMax improper array index -> OOB write
                      (sibling of CVE-2024-47796)
    CVE-2026-3650   - GDCM memory-leak DoS via non-standard VR in file meta
    CVE-2026-5437   - Orthanc DicomStreamReader meta-header OOB read
                      (sibling CVE-2026-5442; batch CVE-2026-5437..5445)
    CVE-2026-10528  - Orthanc/DCMTK stack overflow via DcmItem::read recursion
                      (structural trigger / regression seed, like the UAF entries)
    CVE-2026-32711  - pydicom FileSet/DICOMDIR path traversal via the
                      Referenced File ID (0004,1500); fixed in pydicom 3.0.2/2.4.5
    CVE-2024-28130  - DCMTK dcmpstat type confusion: VOI LUT Sequence (0028,3010)
                      emitted as a non-SQ VR (Talos TALOS-2024-1957)
    CVE-2015-8396   - GDCM ImageRegionReader::ReadIntoBuffer integer overflow
    CVE-2024-22373  - GDCM JPEG2000Codec::DecodeByStreamsCommon OOB write
    CVE-2024-22391  - GDCM LookupTable::SetLUT heap overflow (palette LUT)
    CVE-2024-25569  - GDCM RAWCodec::DecodeBytes OOB read (geometry vs pixeldata)
    CVE-2025-48429  - GDCM RLECodec::DecodeByStreams OOB read (NumberOfSegments>15)
    CVE-2025-52582  - GDCM Overlay::GrabOverlayFromPixelData OOB read
    CVE-2025-11266  - GDCM encapsulated fragment/BOT integer-underflow OOB write
    CVE-2026-5441   - Orthanc DecodePsmctRle1 (Philips PMSCT_RLE1) OOB read
                      (structural trigger)
    CVE-2026-5442   - Orthanc image-decoder integer overflow (dimensions as UL)
    CVE-2026-5443   - Orthanc PALETTE COLOR width*height 32-bit multiply overflow
    CVE-2026-5444   - Orthanc embedded-PAM image dimension overflow
    CVE-2026-5445   - Orthanc DecodeLookupTable palette index past LUT size
                      (Orthanc 5441..5445 are CERT/CC VU#536588, fixed in 1.12.11)
    CVE-2026-50003  - DCMTK C-GET bit-preserving storage path traversal
                      from a malicious SCP to a client/SCU
    CVE-2026-50254  - DCMTK storescp crafted association request memory leak DoS
    CVE-2026-35505  - DCMTK dcmnet crafted association request memory leak DoS
    CVE-2026-52868  - DCMTK worklist filesystem cross-AE path traversal/read
    CVE-2026-44628  - DCMTK worklist C-FIND type confusion crash

  Config-file CVEs exercised by the grey-box dcmqrscp track live under
  fuzz/configs/malformed/: CVE-2020-36855, CVE-2022-4981.

Inspired-by bug classes (metadata['cve_related'], not reproductions):
    CVE-2024-22100  - heap overflow      -> integer-overflow / oversized-value
    CVE-2024-25578  - out-of-bounds write -> length-mismatch / oob-offset / lut-bounds
    CVE-2024-28877  - stack overflow      -> recursion-stack-exhaustion

Example:
    from c_scare.attacks import ParserAttacks, CVEAttacks, ProtocolSeedGenerator

    # Generate test corpus
    corpus = ParserAttacks.generate_corpus('/output', count=100)

    # CVE-specific tests
    for attack in CVEAttacks.cve_2024_24793_duplicate_meta_tags():
        test_target(attack.payload)

    # Seed an AFL++/AFLNet corpus (the engines own the mutation loop)
    for result in ProtocolSeedGenerator.all(count=100):
        save_seed(result.payload)
"""
from ._common import *
from ._injection import _injection_base_dataset, _payload_lookup
from ._dimse import (
    ICSMA_26_181_01, _cfind_pdata_bytes, _cstore_pdata_bytes,
    _cstore_sequence_bytes, _icsma_metadata,
)
from ._negotiation import (
    _ITEM_MAX_LENGTH, _ITEM_IMPLEMENTATION_CLASS_UID,
    _ITEM_ASYNC_OPERATIONS_WINDOW, _ITEM_ROLE_SELECTION,
    _ITEM_IMPLEMENTATION_VERSION, _ITEM_SOP_EXTENDED_NEGOTIATION,
    _ITEM_SOP_COMMON_EXTENDED_NEGOTIATION, _ITEM_USER_IDENTITY_RQ,
    USER_IDENTITY_USERNAME, USER_IDENTITY_USERNAME_PASSCODE,
    USER_IDENTITY_KERBEROS, USER_IDENTITY_SAML, USER_IDENTITY_JWT,
    _user_identity_bytes, _baseline_user_info, _negotiation_rq,
    _negotiation_metadata,
)
from ._dimse_n import _n_pdata_bytes, _n_service_sequence, _dimse_n_metadata
from .fileset import FileSetAttack, FileSetAttacks
from .parser import ParserAttacks
from .protocol import ProtocolAttacks
from .memory import MemoryAttacks
from .logic import LogicAttacks
from .storage import StorageSCPAbuseAttacks
from .command_injection import CommandInjectionAttacks
from .path_traversal import PathTraversalAttacks
from .state_machine import StateMachineAttacks
from .negotiation import NegotiationAttacks
from .dimse_n import DimseNAttacks
from .cve import CVEAttacks
from .fuzzer import FuzzerRegressionAttacks
from .seeds import (
    ProtocolSeedGenerator, TargetedSeedGenerator, CombinedAttacks,
    ProtocolFuzzer, TargetedFuzzer,
)

__all__ = [
    'AttackVerdict',
    'AttackResult',
    # Attack pattern classes
    'ParserAttacks',
    'ProtocolAttacks',
    'NegotiationAttacks',
    'MemoryAttacks',
    'LogicAttacks',
    'StorageSCPAbuseAttacks',
    'CommandInjectionAttacks',
    'PathTraversalAttacks',
    'StateMachineAttacks',
    'DimseNAttacks',
    'FileSetAttack',
    'FileSetAttacks',
    'CVEAttacks',
    'FuzzerRegressionAttacks',
    # Seed generators (corpus emitters for AFL++/AFLNet; not fuzzing engines)
    'ProtocolSeedGenerator',
    'TargetedSeedGenerator',
    'CombinedAttacks',
    # Deprecated aliases
    'ProtocolFuzzer',
    'TargetedFuzzer',
]
