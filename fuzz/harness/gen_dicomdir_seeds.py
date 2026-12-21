#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""DICOMDIR seed corpus for the AFL++ dcmgpdir file target.

DICOMDIR stores a *flat* ``DirectoryRecordSequence``: each record item
carries ``OffsetOfTheNextDirectoryRecord`` (0004,1400) and
``OffsetOfReferencedLowerLevelDirectoryEntity`` (0004,1420) byte offsets
linking to sibling and child records. This generator emits minimal
MediaStorageDirectoryStorage files with a shallow PATIENT/STUDY/SERIES/IMAGE
tree plus single-child record chains nested ``depth`` levels deep, steering
dcmgpdir's recursive ``moveRecordToTree`` walk (the bug class behind
CVE-2026-44035) toward its recursion limit. Seeds are inert scaffolding —
no referenced files need to exist for the parser to walk the tree.

pydicom does not compute the DICOMDIR offset fields, so records are written
with placeholder UL values and the offsets are patched in-place after
serialization (the UL value field is always 4 bytes, so patching never
shifts bytes).
"""
import sys
from io import BytesIO
from pathlib import Path

import pydicom
from pydicom.dataelem import DataElement
from pydicom.dataset import Dataset, FileDataset
from pydicom.sequence import Sequence as PydicomSequence
from pydicom.uid import MediaStorageDirectoryStorage, generate_uid

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from c_scare.profiles import load_profile  # noqa: E402

NESTING_DEPTHS = (8, 32, 128)

# DICOMDIR record-linking tags (PS3.6). Values are patched post-write.
_NEXT_OFFSET_TAG = (0x0004, 0x1400)
_LOWER_OFFSET_TAG = (0x0004, 0x1420)
_FIRST_ROOT_TAG = (0x0004, 0x1200)
_LAST_ROOT_TAG = (0x0004, 0x1202)
_SEQ_TAG = (0x0004, 0x1220)


def _ul(tag: tuple[int, int], value: int = 0) -> DataElement:
    return DataElement(tag, "UL", value)


def _record(record_type: str, file_id: str | None = None,
            extras: list[DataElement] | None = None) -> Dataset:
    """One DICOMDIR record item with placeholder offset fields."""
    rec = Dataset()
    rec.add(_ul(_NEXT_OFFSET_TAG))
    rec.add(DataElement((0x0004, 0x1410), "US", 0xFFFF))  # RecordInUseFlag
    rec.add(_ul(_LOWER_OFFSET_TAG))
    rec.add(DataElement((0x0004, 0x1430), "CS", record_type))
    if file_id:
        rec.add(DataElement((0x0004, 0x1500), "CS", file_id.split("/")))
    for el in extras or ():
        rec.add(el)
    return rec


def _baseline_records() -> list[Dataset]:
    """PATIENT -> STUDY -> SERIES -> IMAGE, in flat DFS order."""
    return [
        _record("PATIENT", extras=[
            DataElement((0x0010, 0x0020), "LO", "C-SCARE-0001"),
        ]),
        _record("STUDY", extras=[
            DataElement((0x0020, 0x000D), "UI", "1.2.826.0.1.3680043.10.543.1"),
        ]),
        _record("SERIES", extras=[
            DataElement((0x0020, 0x000E), "UI", "1.2.826.0.1.3680043.10.543.1.2"),
        ]),
        _record("IMAGE", "CSCARE/IMAGE/1", extras=[
            DataElement((0x0020, 0x0013), "IS", 1),
        ]),
    ]


def _chain_records(depth: int) -> list[Dataset]:
    """A single-child SERIES...SERIES->IMAGE chain ``depth`` records deep."""
    records = []
    for level in range(depth - 1):
        records.append(_record("SERIES", extras=[
            DataElement((0x0020, 0x000E), "UI",
                        f"1.2.826.0.1.3680043.10.543.1.2.{level}"),
        ]))
    records.append(_record("IMAGE", f"CSCARE/IMAGE/{depth}", extras=[
        DataElement((0x0020, 0x0013), "IS", depth),
    ]))
    return records


def _build_dicomdir(records: list[Dataset]) -> FileDataset:
    file_meta = Dataset()
    file_meta.MediaStorageSOPClassUID = MediaStorageDirectoryStorage
    file_meta.MediaStorageSOPInstanceUID = generate_uid()
    file_meta.TransferSyntaxUID = pydicom.uid.ExplicitVRLittleEndian
    file_meta.ImplementationClassUID = generate_uid()

    ds = FileDataset("DICOMDIR", {}, file_meta=file_meta, preamble=b"\0" * 128)
    ds.SOPClassUID = MediaStorageDirectoryStorage
    ds.SOPInstanceUID = file_meta.MediaStorageSOPInstanceUID
    ds.add(DataElement((0x0004, 0x1130), "CS", "CSCARE"))
    ds.add(_ul(_FIRST_ROOT_TAG))
    ds.add(_ul(_LAST_ROOT_TAG))
    ds.add(DataElement((0x0004, 0x1212), "US", 0))  # FileSetConsistencyFlag
    ds.add(DataElement(_SEQ_TAG, "SQ", PydicomSequence(records)))
    ds.is_little_endian = True
    ds.is_implicit_VR = False
    return ds


def _item_offsets(data: bytes) -> list[int]:
    """Byte offsets of each DirectoryRecordSequence item in ``data``.

    Handles both definite-length sequences (what pydicom writes) and
    undefined-length sequences (what most DICOMDIR writers emit).
    """
    prefix = bytes((_SEQ_TAG[0] & 0xFF, _SEQ_TAG[0] >> 8,
                    _SEQ_TAG[1] & 0xFF, _SEQ_TAG[1] >> 8)) + b"SQ\x00\x00"
    start = data.index(prefix)
    seq_length = int.from_bytes(data[start + 8:start + 12], "little")
    pos = start + 12
    end = pos + seq_length if seq_length != 0xFFFFFFFF else len(data)
    offsets: list[int] = []
    while pos < end:
        if data[pos:pos + 4] == b"\xfe\xff\xdd\xe0":  # sequence delimitation
            break
        if data[pos:pos + 4] != b"\xfe\xff\x00\xe0":  # item header
            raise ValueError(f"expected item header at offset {pos}")
        length = int.from_bytes(data[pos + 4:pos + 8], "little")
        offsets.append(pos)
        if length == 0xFFFFFFFF:  # undefined-length item
            pos = data.index(b"\xfe\xff\xed\xe0", pos + 8) + 8
        else:
            pos += 8 + length
    return offsets


def _patch_ul_values(data: bytearray, tag: tuple[int, int], values: list[int]) -> None:
    """Write ``values`` into successive UL elements of ``tag`` in ``data``."""
    pattern = bytes((tag[0] & 0xFF, tag[0] >> 8, tag[1] & 0xFF, tag[1] >> 8)) \
        + b"UL\x04\x00"
    cursor = 0
    for value in values:
        idx = data.index(pattern, cursor)
        data[idx + len(pattern):idx + len(pattern) + 4] = value.to_bytes(4, "little")
        cursor = idx + len(pattern) + 4


def _write_dicomdir(records: list[Dataset], path: Path) -> None:
    """Serialize ``records`` as a DICOMDIR with correct offset links.

    Every record links to the next record as its lower-level child (a
    single-child chain); siblings are unused, so all next-record offsets
    stay 0. The root-level first/last offsets point at the first record.
    """
    _build_dicomdir(records).save_as(str(path), write_like_original=False)
    data = bytearray(path.read_bytes())
    offsets = _item_offsets(bytes(data))
    if len(offsets) != len(records):
        raise ValueError(f"{path}: {len(offsets)} items for {len(records)} records")

    next_values = [0] * len(records)
    lower_values = [offsets[i + 1] if i + 1 < len(records) else 0
                    for i in range(len(records))]
    _patch_ul_values(data, _NEXT_OFFSET_TAG, next_values)
    _patch_ul_values(data, _LOWER_OFFSET_TAG, lower_values)
    _patch_ul_values(data, _FIRST_ROOT_TAG, [offsets[0]])
    _patch_ul_values(data, _LAST_ROOT_TAG, [offsets[0]])
    path.write_bytes(bytes(data))


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    target = argv[0] if argv else "dcmgpdir"
    profile = load_profile(target)
    out_dir = Path(profile.seeds_dir) if profile.seeds_dir else REPO_ROOT / "fuzz" / "seeds" / target
    out_dir.mkdir(parents=True, exist_ok=True)

    _write_dicomdir(_baseline_records(), out_dir / "dicomdir_baseline.dcm")
    print(f"  wrote {out_dir / 'dicomdir_baseline.dcm'} [baseline tree]")

    for depth in NESTING_DEPTHS:
        _write_dicomdir(_chain_records(depth), out_dir / f"dicomdir_nested_{depth}.dcm")
        print(f"  wrote {out_dir / f'dicomdir_nested_{depth}.dcm'} "
              f"[record chain depth={depth}]")

    print(f"dicomdir seed corpus ready in {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
