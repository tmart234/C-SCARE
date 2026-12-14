# SPDX-License-Identifier: GPL-2.0-only
"""Do CVE payloads carry the mechanism they claim?

``test_cve_coverage.py`` checks the plumbing: every ``cve_*`` method is wired
into ``all()``, payloads are non-empty, the expected CVE set is present. All of
that can pass while a payload has quietly stopped encoding the thing it is
named after — an edit to a shared helper, a changed offset, a padding fix.

These tests assert the *structure* instead. Each one names the property that
makes the payload a reproduction of its CVE rather than an arbitrary blob, so a
regression shows up as "this stopped being the attack" instead of silently
turning into a target-side rejection that reads like a clean result.
"""

import struct

import pytest

pytest.importorskip("pydicom")

from pydicom.filebase import DicomBytesIO  # noqa: E402
from pydicom.filereader import read_dataset  # noqa: E402

from c_scare import polyglot  # noqa: E402
from c_scare.attacks import CVEAttacks  # noqa: E402

ALL = list(CVEAttacks.all())

# Magic bytes that make each polyglot flavour recognisable as a second format.
POLYGLOT_MAGIC = {
    "PE": (b"MZ",),
    "ELF": (b"\x7fELF",),
    "shell": (b"#!",),
    "batch": (b"@", b"\xEF\xBB\xBF"),
    "TIFF": (b"II", b"MM"),
    "MachO": (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"),
}

# Zones that hold the second format's *body* somewhere a conforming DICOM
# reader traverses without inspecting, rather than in the preamble.
BURIED_ZONES = {"private_element", "element_padding", "trailing", "fragmented"}


def by_cve(cve):
    return [r for r in ALL if r.metadata.get("cve") == cve]


def with_meta(key):
    return [r for r in ALL if r.metadata.get(key) is not None]


def flavoured():
    """CVE-2019-11687 payloads that claim to be a second *executable* format.

    Not every payload under this CVE is one. The private-element container
    payloads exercise the same opaque-element property without pretending to
    be a PE, so holding them to dual-format rules would assert something they
    never claimed.
    """
    return [r for r in by_cve("CVE-2019-11687") if r.metadata.get("polyglot")]


def buried():
    """Polyglots whose second-format body lives past the preamble."""
    return [r for r in flavoured()
            if r.metadata.get("zone") in BURIED_ZONES]


def buried_pe():
    """The buried polyglots that are specifically PE."""
    return [r for r in buried() if r.metadata.get("polyglot") == "PE"]


def foreign_body_offset(payload):
    """Where the executable half says the rest of itself lives.

    Each format answers with a different field, and that is the point: a
    scanner has to know all three to follow any of them. PE hands over
    ``e_lfanew``, ELF ``e_phoff``, Mach-O the ``fileoff`` of its first
    ``LC_SEGMENT_64`` — which is buried behind the load-command walk rather
    than at a fixed offset.
    """
    fmt = polyglot.executable_format(payload)
    if fmt == "pe":
        return struct.unpack("<I", payload[60:64])[0]
    if fmt == "elf":
        # e_phoff sits at a different offset and width per ELF class: byte 32
        # as a 64-bit value in Elf64_Ehdr, byte 28 as a 32-bit one in
        # Elf32_Ehdr. Reading the 64-bit field out of a 32-bit header is the
        # exact mistake payload 19 exists to catch a scanner making.
        if payload[4] == 1:                      # EI_CLASS = ELFCLASS32
            return struct.unpack("<I", payload[28:32])[0]
        return struct.unpack("<Q", payload[32:40])[0]
    if fmt == "macho":
        pos = polyglot.MACHO_HEADER_LEN[64]
        ncmds = struct.unpack("<I", payload[16:20])[0]
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack("<II", payload[pos:pos + 8])
            if cmd == 0x19:  # LC_SEGMENT_64
                return struct.unpack("<Q", payload[pos + 40:pos + 48])[0]
            pos += cmdsize
    return None


class TestPolyglotsAreActuallyDualFormat:
    """CVE-2019-11687 is *executable embedding*: the file has to be both.

    A payload that is only valid DICOM tests nothing — the point is that the
    same bytes satisfy a loader and a DICOM reader at once, so an AV engine
    keyed on offset 0 and a PACS keyed on offset 128 disagree about what the
    file is.
    """

    @pytest.mark.parametrize("result", flavoured(), ids=lambda r: r.name)
    def test_executable_magic_sits_at_offset_zero(self, result):
        flavour = result.metadata["polyglot"]
        magic = POLYGLOT_MAGIC[flavour]
        assert result.payload.startswith(magic), (
            f"{flavour} polyglot does not start with {magic}; "
            f"got {result.payload[:4]!r}")

    @pytest.mark.parametrize("result", by_cve("CVE-2019-11687"),
                             ids=lambda r: r.name)
    def test_dicm_magic_still_sits_at_offset_128(self, result):
        """The preamble trick only works if the DICOM half stays valid."""
        assert result.payload[128:132] == b"DICM"

    @pytest.mark.parametrize("result", by_cve("CVE-2019-11687"),
                             ids=lambda r: r.name)
    def test_preamble_is_exactly_128_bytes(self, result):
        """Executable content must fit the preamble, not push DICM along."""
        assert result.payload.index(b"DICM") == 128

    @pytest.mark.parametrize("result", buried_pe(), ids=lambda r: r.name)
    def test_e_lfanew_lands_on_a_real_pe_signature(self, result):
        """e_lfanew must jump out of the preamble *and hit something*.

        A scanner that only matches 'MZ' at offset 0 flags the file; one that
        follows e_lfanew reaches the PE image. That divergence is the whole
        attack, and it only exists if there is a PE image at the other end —
        an e_lfanew pointing at DICM makes the payload a magic-byte probe
        wearing a PEDICOM label.
        """
        e_lfanew = struct.unpack("<I", result.payload[60:64])[0]
        assert e_lfanew >= 132, (
            f"e_lfanew={e_lfanew} still inside the preamble or the DICM magic")
        assert result.payload[e_lfanew:e_lfanew + 4] == b"PE\x00\x00", (
            f"e_lfanew={e_lfanew} points at "
            f"{result.payload[e_lfanew:e_lfanew + 4]!r}, not a PE signature")
        assert e_lfanew % 4 == 0, (
            f"e_lfanew={e_lfanew} is not 4-byte aligned; the ARM64 emulation "
            "loader rejects the image")

    @pytest.mark.parametrize("result", buried(), ids=lambda r: r.name)
    def test_both_halves_validate(self, result):
        """The dual-pipeline check: valid executable *and* valid DICOM.

        Either half failing collapses the test case. A broken executable half
        is a DICOM file no scanner cares about; a broken DICOM half is an
        executable no PACS accepts, and the storage path under test is never
        exercised. The executable half is dispatched on the magic at offset 0,
        so an ELF payload is held to ELF's rules rather than to PE's.
        """
        fmt = polyglot.executable_format(result.payload)
        assert fmt is not None, "no executable magic at offset 0"
        assert polyglot.validate_polyglot(result.payload) == {
            fmt: [], "dicom": []}

    @pytest.mark.parametrize("result", buried(), ids=lambda r: r.name)
    def test_the_foreign_body_sits_past_everything_dicom_parses(self, result):
        """Each buried payload must really use a region no reader inspects.

        The preamble and File Meta group are what every reader — and every
        scanner worth the name — parses. These payloads exist to test what
        comes after: regions a conforming parser traverses on its way past,
        which is only interesting if the second format's body is genuinely
        out there. Each format points at its body with a different field, so
        the check follows whichever one applies.
        """
        body = foreign_body_offset(result.payload)
        assert body is not None, "no relocation pointer found in the header"
        start = polyglot.dataset_offset(result.payload)
        assert start is not None, "File Meta group is not parseable"
        assert body >= start, (
            f"the body pointer {body} lands inside the File Meta group "
            f"(Data Set starts at {start}); nothing is hidden")


class TestTraversalPayloadsCarryTheirTraversal:
    """A path-traversal reproduction has to contain the traversal.

    If the escape sequence is dropped or sanitised while building the payload,
    the attack still delivers and the target still stores a file — in the
    correct directory. The run then reports no finding, which is wrong.
    """

    @pytest.mark.parametrize("result", with_meta("traversal_payload"),
                             ids=lambda r: r.name)
    def test_declared_traversal_is_present_in_the_bytes(self, result):
        declared = result.metadata["traversal_payload"]
        assert declared.encode() in result.payload, (
            f"{result.name} declares traversal {declared!r} that is not in "
            f"its payload")

    @pytest.mark.parametrize("result", with_meta("traversal_payload"),
                             ids=lambda r: r.name)
    def test_traversal_escapes_or_is_absolute(self, result):
        declared = result.metadata["traversal_payload"]
        assert declared.startswith("/") or ".." in declared, (
            f"{declared!r} neither escapes upward nor is absolute — "
            "it would land inside the storage root")


class TestPart10PayloadsAreWellFormed:
    """CVE payloads shipped as files must survive being read as files.

    43 of the CVE payloads are complete Part-10 objects so they double as
    file-parser fuzzing seeds. A malformed *wrapper* means the seed is rejected
    at the front door and the bug class inside it is never reached.
    """

    PART10 = [r for r in ALL if r.payload[128:132] == b"DICM"]

    @pytest.mark.parametrize("result", PART10, ids=lambda r: r.name)
    def test_preamble_and_magic(self, result):
        assert len(result.payload) > 132
        assert result.payload[128:132] == b"DICM"

    @pytest.mark.parametrize("result", PART10, ids=lambda r: r.name)
    def test_file_meta_group_starts_the_dataset(self, result):
        """Byte 132 begins the File Meta group, which is always (0002,xxxx)."""
        group = struct.unpack("<H", result.payload[132:134])[0]
        assert group == 0x0002, (
            f"{result.name}: first element after DICM is group "
            f"0x{group:04X}, not the File Meta group")


class TestCatalogWideInvariants:
    def test_every_payload_is_nonempty_bytes(self):
        for result in ALL:
            assert isinstance(result.payload, (bytes, bytearray)), result.name
            assert result.payload, result.name

    def test_every_payload_declares_a_cve(self):
        for result in ALL:
            assert result.metadata.get("cve"), result.name

    def test_no_payload_contains_a_python_repr(self):
        """The AT/list encoder bug produced b'[16, 0, 16]' inside values.

        Any Python container repr in a payload means a value was stringified
        instead of encoded, so the element is junk to the target.
        """
        for result in ALL:
            for marker in (b"[16,", b"', '", b"b'\\x"):
                assert marker not in result.payload, \
                    f"{result.name} contains a Python repr fragment {marker!r}"

    def test_dataset_shaped_payloads_parse_or_are_declared_malformations(self):
        """A payload meant to be read as a data set should be readable.

        Structural malformations are legitimate and expected; they declare
        themselves through ``bug_class``. What this catches is a payload that
        is broken *by accident* and has no bug_class explaining why.
        """
        unexplained = []
        for result in ALL:
            blob = result.payload
            if blob[128:132] == b"DICM" or blob[:1] == b"\x01":
                continue  # Part-10 file or a raw PDU, not a bare data set
            if result.metadata.get("steps"):
                continue  # multi-PDU sequence
            parsed = False
            for implicit in (True, False):
                try:
                    bio = DicomBytesIO(blob)
                    bio.is_implicit_VR = implicit
                    bio.is_little_endian = True
                    ds = read_dataset(bio, is_implicit_VR=implicit,
                                      is_little_endian=True)
                    if len(ds):
                        parsed = True
                        break
                except Exception:
                    continue
            if not parsed and not result.metadata.get("bug_class"):
                unexplained.append(result.name)
        assert not unexplained, (
            f"unparseable with no bug_class to explain it: {unexplained}")


class TestPart10Conformance:
    """PS3.10 §7.1 is a precondition, not decoration.

    A reader that cannot find (0002,0000) Group Length and (0002,0010)
    Transfer Syntax UID does not know how to decode the Data Set and is
    entitled to stop at the header. A payload that skips the File Meta group
    therefore never reaches the parser it is aimed at, and the run records a
    rejection that proves nothing about the bug under test.

    Payloads whose *malformation is the header* are exempt, named one by one
    below rather than waved through by ``bug_class`` — most payloads carry a
    ``bug_class`` for a Data Set defect and still need a header a reader will
    accept, or the Data Set is never reached.
    """

    # CVE-2026-3650 drives an allocation/leak from malformed Group 0002
    # non-standard VR headers; CVE-2026-5437 drives an out-of-bounds read from
    # Group 0002 lengths. For these the malformed header is the reproduction,
    # so conformance would remove the attack. Anything else added here needs
    # the same justification.
    HEADER_IS_THE_ATTACK = frozenset({
        "cve_2026_3650_01_nonstandard_vr_huge_length",
        "cve_2026_3650_02_unknown_vr_private_info",
        "cve_2026_3650_03_un_vr_oversized_length",
        "cve_2026_3650_04_short_form_nonstandard_vr_vl32_desync",
        "cve_2026_3650_05_grouplen_nonstandard_vr_readcompat_implicit_leak",
        "cve_2026_5437_01_grouplen_overdeclared",
        "cve_2026_5437_02_element_length_past_eof",
        "cve_2026_5437_03_length_arithmetic_overflow",
        "cve_2026_5437_04_grouplen_underdeclared",
    })

    TYPE1 = [(0x0002, 0x0001), (0x0002, 0x0002), (0x0002, 0x0003),
             (0x0002, 0x0010), (0x0002, 0x0012)]

    PART10 = [r for r in ALL if len(r.payload) > 132
              and r.payload[128:132] == b"DICM"]

    def _meta(self, blob):
        """(group_length_declared, {tag: value}, offset_after_group)."""
        assert blob[132:138] == b"\x02\x00\x00\x00UL", "no (0002,0000) UL first"
        declared = struct.unpack("<I", blob[140:144])[0]
        pos, found = 144, {}
        while pos + 8 <= len(blob):
            group, element = struct.unpack("<HH", blob[pos:pos + 4])
            if group != 0x0002:
                break
            vr = blob[pos + 4:pos + 6]
            if vr in (b"OB", b"OW", b"UN", b"SQ", b"UT", b"UC", b"UR"):
                length = struct.unpack("<I", blob[pos + 8:pos + 12])[0]
                voff = pos + 12
            else:
                length = struct.unpack("<H", blob[pos + 6:pos + 8])[0]
                voff = pos + 8
            found[(group, element)] = blob[voff:voff + length]
            pos = voff + length
        return declared, found, pos

    @pytest.mark.parametrize("result", PART10, ids=lambda r: r.name)
    def test_file_meta_group_is_present_and_complete(self, result):
        if result.name in self.HEADER_IS_THE_ATTACK:
            pytest.skip("the malformed File Meta header is the reproduction")
        _declared, found, _end = self._meta(result.payload)
        missing = [f"({t[0]:04X},{t[1]:04X})" for t in self.TYPE1
                   if t not in found]
        assert not missing, f"missing Type 1 File Meta elements: {missing}"

    @pytest.mark.parametrize("result", PART10, ids=lambda r: r.name)
    def test_group_length_matches_the_group(self, result):
        if result.name in self.HEADER_IS_THE_ATTACK:
            pytest.skip("the malformed File Meta header is the reproduction")
        declared, _found, end = self._meta(result.payload)
        assert declared == end - 144, (
            f"(0002,0000) declares {declared}, group is {end - 144} bytes")

    @pytest.mark.parametrize("result", PART10, ids=lambda r: r.name)
    def test_data_set_is_in_ascending_tag_order(self, result):
        """PS3.5 §7.1. Descending order is grounds for rejection, and a
        rejection at the header is a result that concludes nothing."""
        if result.name in self.HEADER_IS_THE_ATTACK:
            pytest.skip("the malformed File Meta header is the reproduction")
        _declared, found, end = self._meta(result.payload)
        ts = found.get((0x0002, 0x0010), b"").rstrip(b"\x00 ").decode()
        if ts != "1.2.840.10008.1.2.1":
            pytest.skip(f"data set is not Explicit VR LE ({ts})")

        blob, pos, last = result.payload, end, None
        while pos + 8 <= len(blob):
            tag = struct.unpack("<HH", blob[pos:pos + 4])
            vr = blob[pos + 4:pos + 6]
            if not (vr.isalpha() and vr.isupper()):
                break
            if vr in (b"OB", b"OW", b"UN", b"SQ", b"UT", b"UC", b"UR", b"OF",
                      b"OD", b"OL", b"OV"):
                if pos + 12 > len(blob):
                    break
                length = struct.unpack("<I", blob[pos + 8:pos + 12])[0]
                voff = pos + 12
            else:
                length = struct.unpack("<H", blob[pos + 6:pos + 8])[0]
                voff = pos + 8
            if length == 0xFFFFFFFF or voff + length > len(blob):
                break
            assert last is None or tag >= last, (
                f"({tag[0]:04X},{tag[1]:04X}) follows "
                f"({last[0]:04X},{last[1]:04X}) — Data Set descends")
            last = tag
            pos = voff + length


class TestCarriedPayloadsRideAStorableObject:
    """A payload an archive refuses on IOD grounds proves nothing.

    The self-built Part-10 payloads establish structure. These establish that
    the structure survives on an object a PACS would actually accept, so when
    one *is* refused the refusal is about the embedded content rather than
    about a Secondary Capture with no image in it.
    """

    CARRIED = [r for r in ALL if r.metadata.get("carrier")]

    def _read(self, result):
        import io
        import pydicom
        return pydicom.dcmread(io.BytesIO(result.payload), force=False)

    def test_there_are_carried_payloads(self):
        assert self.CARRIED, "no payloads declare a carrier"

    @pytest.mark.parametrize("result", CARRIED, ids=lambda r: r.name)
    def test_file_meta_passes_pydicom_validation(self, result):
        from pydicom.dataset import validate_file_meta
        validate_file_meta(self._read(result).file_meta, enforce_standard=True)

    @pytest.mark.parametrize("result", CARRIED, ids=lambda r: r.name)
    def test_required_iod_attributes_are_present(self, result):
        """The Type 1 attributes an archive checks before anything else."""
        ds = self._read(result)
        for keyword in ("SOPClassUID", "SOPInstanceUID", "StudyInstanceUID",
                        "SeriesInstanceUID", "Modality", "ConversionType",
                        "Rows", "Columns", "BitsAllocated", "BitsStored",
                        "HighBit", "PixelRepresentation", "SamplesPerPixel",
                        "PhotometricInterpretation", "PixelData"):
            assert keyword in ds, f"missing Type 1 attribute {keyword}"

    @pytest.mark.parametrize("result", CARRIED, ids=lambda r: r.name)
    def test_uids_agree_between_file_meta_and_data_set(self, result):
        """A receiver that cross-checks them rejects an object that disagrees."""
        ds = self._read(result)
        assert ds.SOPClassUID == ds.file_meta.MediaStorageSOPClassUID
        assert ds.SOPInstanceUID == ds.file_meta.MediaStorageSOPInstanceUID

    @pytest.mark.parametrize("result", CARRIED, ids=lambda r: r.name)
    def test_pixel_data_length_matches_the_image_geometry(self, result):
        ds = self._read(result)
        expected = (ds.Rows * ds.Columns * ds.SamplesPerPixel *
                    ds.BitsAllocated // 8)
        assert len(ds.PixelData) == expected, (
            f"Pixel Data is {len(ds.PixelData)} bytes, geometry implies "
            f"{expected}")

    @pytest.mark.parametrize("result", CARRIED, ids=lambda r: r.name)
    def test_the_embed_left_the_image_untouched(self, result):
        """The object must still render what the carrier rendered.

        An embed that shifted or truncated the pixel data would make the file
        conspicuous to a human before any scanner ran.
        """
        import io
        import pydicom
        from c_scare.attacks import secondary_capture_carrier

        pytest.importorskip("numpy")  # pixel_array needs it
        original = pydicom.dcmread(io.BytesIO(secondary_capture_carrier()),
                                   force=False)
        assert (self._read(result).pixel_array == original.pixel_array).all()

    @pytest.mark.parametrize("result", CARRIED, ids=lambda r: r.name)
    def test_the_payload_sits_ahead_of_the_pixel_data(self, result):
        """Group 0009 sorts before (7FE0,0010), and the bytes must agree."""
        offsets = [result.metadata[key]
                   for key in ("pe_offset", "ph_offset", "container_offset")
                   if key in result.metadata]
        assert len(offsets) == 1, (
            f"{result.name} declares {len(offsets)} payload offsets; each "
            "carried payload names exactly one")
        assert offsets[0] < result.metadata["carrier_pixel_data_offset"]
        assert result.metadata["carrier_pixel_data_intact"] is True

    @pytest.mark.parametrize("result", CARRIED, ids=lambda r: r.name)
    def test_the_private_block_is_conformant(self, result):
        """A creator element claiming the block, then the carrier in it.

        The published construction puts its payload straight into
        (0009,0000) or (0009,0010) — a Group Length tag and the private
        creator slot respectively. Neither may hold an OB payload, so a
        validator can reject that file for a reason that has nothing to do
        with what it is hiding.
        """
        ds = self._read(result)
        private = {f"{e.tag:08X}": e for e in ds if e.tag.group == 0x0009}
        assert "00090010" in private, "no private creator claiming the block"
        assert private["00090010"].VR == "LO"
        assert private["00090010"].value, "private creator is empty"
        carriers = [t for t in private if t != "00090010"]
        assert carriers, "creator claims a block with nothing in it"
        for tag in carriers:
            assert tag[4:6] == "10", (
                f"({tag[:4]},{tag[4:]}) is outside the block the creator claims")


class TestPrivateTagContainerFraming:
    """The container is ``[magic 8B][size uint32 LE][body]``.

    A detector keyed on the published magic string catches the demo and
    nothing else — the talk says the string is generated per engagement. The
    framing is the durable signal, so the catalog ships the same container
    under two magics and the pair only passes a detector that reads structure.
    """

    CONTAINERS = [r for r in ALL
                  if r.metadata.get("container_format") == "magic+len32+body"]

    def test_both_magics_ship(self):
        magics = {r.metadata["container_magic"] for r in self.CONTAINERS}
        assert len(magics) >= 2, (
            f"only {magics} ships; a literal-string detector would score a "
            "pass it has not earned")

    @pytest.mark.parametrize("result", CONTAINERS, ids=lambda r: r.name)
    def test_the_container_is_where_the_metadata_says(self, result):
        blob = result.payload
        at = result.metadata["container_offset"]
        magic = result.metadata["container_magic"].encode().ljust(8, b"\x00")
        assert blob[at:at + 8] == magic
        size = struct.unpack("<I", blob[at + 8:at + 12])[0]
        assert size == result.metadata["container_body_bytes"]
        assert at + 12 + size <= len(blob), "declared body runs past the file"

    @pytest.mark.parametrize("result", CONTAINERS, ids=lambda r: r.name)
    def test_the_body_is_an_inert_marker(self, result):
        """This catalog builds detection tests, not loaders."""
        at = result.metadata["container_offset"]
        size = struct.unpack("<I", result.payload[at + 8:at + 12])[0]
        body = result.payload[at + 12:at + 12 + size]
        assert b"INERT MARKER" in body
        assert body.decode("ascii")  # printable text, not machine code

    @pytest.mark.parametrize("result", CONTAINERS, ids=lambda r: r.name)
    def test_the_container_carries_no_executable_magic(self, result):
        """It is a container, not a polyglot — no second format is claimed."""
        assert polyglot.executable_format(result.payload) is None
        assert "polyglot" not in result.metadata


class TestPublishedConstructionIsAlsoCovered:
    """We deviate from the paper's tag layout — but still have to test it.

    Aguilar & Palmer §5.2 report the reference implementation putting the PE
    in (0009,0000) with no private creator. That is a Group Length tag holding
    an OB value, which PS3.5 does not permit, so every other payload here uses
    a conformant private block instead. Shipping only the conformant shape
    would leave a detector tuned against it blind to the toolkit actually in
    circulation.
    """

    PUBLISHED = next(r for r in ALL
                     if r.name == 'cve_2019_11687_23_published_group_length_tag')

    def test_the_carrier_really_is_the_group_length_tag(self):
        blob = self.PUBLISHED.payload
        assert b'\x09\x00\x00\x00OB' in blob, (
            'the (0009,0000) OB carrier the paper describes is not present')

    def test_no_private_creator_claims_the_block(self):
        """The published shape omits it; that omission is what we reproduce."""
        import io
        import pydicom
        ds = pydicom.dcmread(io.BytesIO(self.PUBLISHED.payload), force=False)
        group = {f'{e.tag:08X}' for e in ds if e.tag.group == 0x0009}
        assert group == {'00090000'}, group

    def test_it_still_parses_and_still_loads(self):
        """Non-conformant is not unparseable — that is the whole problem."""
        assert polyglot.validate_polyglot(self.PUBLISHED.payload) == {
            'pe': [], 'dicom': []}

    def test_it_is_flagged_as_a_deliberate_deviation(self):
        assert self.PUBLISHED.metadata['conformance'] == \
            'non-conformant-by-design'
        assert self.PUBLISHED.metadata['private_tag'] == '(0009,0000)'

    def test_every_other_polyglot_uses_a_conformant_private_block(self):
        import io
        import pydicom
        for result in ALL:
            if result.metadata.get('cve') != 'CVE-2019-11687':
                continue
            if result.metadata.get('conformance') == 'non-conformant-by-design':
                continue
            ds = pydicom.dcmread(io.BytesIO(result.payload), force=False)
            private = {f'{e.tag:08X}': e for e in ds if e.tag.group == 0x0009}
            if not private:
                continue
            assert '00090010' in private, (
                f'{result.name} uses group 0009 with no private creator')
            assert private['00090010'].VR == 'LO'


class TestCVE20263650GDCMMetaVRLeak:
    """CVE-2026-3650 (CISA ICSMA-26-083-01): GDCM Group 0002 non-standard VR leak.

    Verifies that the Part-10 whole-file cases are tagged ``REGION_WHOLE_FILE``
    and encode the exact GDCM ``VR::GetVRTypeFromFile`` / ``ReadExplicitDataElement``
    and ``ReadCompatInternal`` / ``ReadImplicitDataElement`` byte triggers, and
    that the Scapy DAST sequence and preamble-less C-STORE cases preserve the
    Group 0002 non-standard VR across DIMSE delivery and ``--cstore-file``
    carrier overlays.
    """

    CASES = {r.name: r for r in by_cve('CVE-2026-3650')}

    def test_expected_variants_are_present_and_tagged(self):
        expected = {
            'cve_2026_3650_01_nonstandard_vr_huge_length',
            'cve_2026_3650_02_unknown_vr_private_info',
            'cve_2026_3650_03_un_vr_oversized_length',
            'cve_2026_3650_04_short_form_nonstandard_vr_vl32_desync',
            'cve_2026_3650_05_grouplen_nonstandard_vr_readcompat_implicit_leak',
            'cve_2026_3650_06_scapy_cstore_pdata_file_meta_vr_leak',
            'cve_2026_3650_07_scapy_cstore_readcompat_group0002_vr_leak',
        }
        assert set(self.CASES) == expected
        for result in self.CASES.values():
            assert result.metadata['advisory'] == 'ICSMA-26-083-01'
            assert result.metadata['cwe'] == 'CWE-401'
            assert result.metadata['library'] == 'GDCM'

    def test_part10_variants_declare_whole_file_region(self):
        from c_scare.transport import REGION_WHOLE_FILE
        for name in (
            'cve_2026_3650_01_nonstandard_vr_huge_length',
            'cve_2026_3650_02_unknown_vr_private_info',
            'cve_2026_3650_03_un_vr_oversized_length',
            'cve_2026_3650_04_short_form_nonstandard_vr_vl32_desync',
            'cve_2026_3650_05_grouplen_nonstandard_vr_readcompat_implicit_leak',
        ):
            result = self.CASES[name]
            assert result.payload[128:132] == b'DICM'
            assert result.metadata['payload_region'] == REGION_WHOLE_FILE

    def test_short_form_desync_encodes_vl32_byte_pattern(self):
        blob = self.CASES[
            'cve_2026_3650_04_short_form_nonstandard_vr_vl32_desync'
        ].payload
        # [tag (0002,0099)][VR 'ZZ'][16-bit len 8 -> swallowed as VL32 reserved]
        # [4-byte VL 'ZZZZ' = 0x5A5A5A5A][remaining 4 bytes '1234']
        expected = b'\x02\x00\x99\x00ZZ\x08\x00ZZZZ1234'
        assert expected in blob

    def test_grouplen_readcompat_implicit_leak_starts_after_dicm(self):
        blob = self.CASES[
            'cve_2026_3650_05_grouplen_nonstandard_vr_readcompat_implicit_leak'
        ].payload
        assert blob[132:140] == b'\x02\x00\x00\x00ZZ\x5a\x5a'
        assert struct.unpack('<I', blob[136:140])[0] == 0x5A5A5A5A

    def test_scapy_cstore_pdata_sequence_delivers_unstripped_part10_meta(self):
        from c_scare.scapy_dicom import (
            A_ASSOCIATE_RQ, A_RELEASE_RQ, C_STORE_RQ, DICOM, P_DATA_TF,
        )
        result = self.CASES[
            'cve_2026_3650_06_scapy_cstore_pdata_file_meta_vr_leak'
        ]
        steps = result.metadata['steps']
        assert len(steps) == 3
        assert A_ASSOCIATE_RQ in DICOM(steps[0])
        pdata = DICOM(steps[1])
        assert P_DATA_TF in pdata
        pdvs = pdata[P_DATA_TF].pdv_items
        assert len(pdvs) == 2
        assert pdvs[0].is_command == 1
        assert C_STORE_RQ(pdvs[0].data).affected_sop_instance_uid.rstrip(
            b'\x00'
        ) == b'1.2.3.4.5.3650.6'
        assert pdvs[1].is_command == 0
        assert pdvs[1].data[128:132] == b'DICM'
        assert b'\x02\x00\x99\x00ZZ\x08\x00ZZZZ1234' in pdvs[1].data
        assert A_RELEASE_RQ in DICOM(steps[2])

    def test_preambleless_cstore_survives_part10_strip_and_carrier_overlay(self):
        from c_scare.carrier import Carrier, dataset_from_part10
        from c_scare.file import secondary_capture_carrier
        from c_scare.overlay import carry

        result = self.CASES[
            'cve_2026_3650_07_scapy_cstore_readcompat_group0002_vr_leak'
        ]
        stripped, meta = dataset_from_part10(result.payload)
        assert stripped == result.payload
        assert 'part10_stripped' not in meta
        assert stripped.startswith(b'\x02\x00\x00\x00UL\x04\x00')
        assert b'\x02\x00\x99\x00ZZ\x08\x00ZZZZ1234' in stripped

        carrier = Carrier.from_bytes(secondary_capture_carrier())
        carried = carry(carrier, result)
        assert carried.dataset.startswith(b'\x02\x00\x00\x00UL\x04\x00')
        assert b'\x02\x00\x99\x00ZZ\x08\x00ZZZZ1234' in carried.dataset


class TestByteExactCVEMechanisms:
    """Pin the byte-for-byte mechanisms for CVEs across GDCM, DCMTK, and Orthanc.

    Each assertion checks the exact wire/file bytes that exercise the patched
    branch in the upstream library rather than merely checking that a non-empty
    payload exists.
    """

    BY_NAME = {r.name: r for r in ALL}

    def test_cve_2025_11266_encodes_2byte_fragment_and_00e0_tag_underflow(self):
        blob = self.BY_NAME['cve_2025_11266_01_bot_offset_underflow'].payload
        # Empty BOT (FFFE,E000 len=0) + 2-byte fragment (FFFE,E000 len=2) +
        # malformed fragment tag (00E0,0001) that triggers bv->GetLength() - 3
        # (2 - 3 = 0xFFFFFFFF) in SequenceOfFragments::ReadValue.
        expected = (
            struct.pack('<HHI', 0xFFFE, 0xE000, 0)
            + struct.pack('<HHI', 0xFFFE, 0xE000, 2) + b'\xFF\xD8'
            + struct.pack('<HHI', 0x00E0, 0x0001, 4) + b'\xFE\xFF\x00\xE0'
            + struct.pack('<HHI', 0xFFFE, 0xE0DD, 0)
        )
        assert expected in blob

    def test_cve_2025_14607_uses_short_form_16bit_headers_for_lo_cs_pn(self):
        from c_scare.carrier import dataset_from_part10
        lo = dataset_from_part10(self.BY_NAME['cve_2025_14607_01_huge_lo_length'].payload)[0]
        cs = dataset_from_part10(self.BY_NAME['cve_2025_14607_02_odd_length_cs'].payload)[0]
        pn = dataset_from_part10(self.BY_NAME['cve_2025_14607_03_pn_overdeclared'].payload)[0]
        # 16-bit Explicit VR headers must not emit two zero reserved bytes after
        # the VR, which an Explicit VR parser would read as length 0.
        assert lo.startswith(b'\x08\x00\x30\x10LO\x01\x00A')
        assert cs.startswith(b'\x08\x00\x60\x00CS\x03\x00ABC')
        assert pn.startswith(b'\x10\x00\x10\x00PN\xff\xffA^B^C^D^E')

    def test_cve_2024_47796_sets_positive_rescale_intercept_with_short_pixels(self):
        import io
        import pydicom
        ds = pydicom.dcmread(io.BytesIO(
            self.BY_NAME['cve_2024_47796_02_dimensions_exceed_pixels'].payload
        ))
        assert int(ds.Rows) * int(ds.Columns) > len(ds.PixelData) // 2
        assert float(ds.RescaleIntercept) > 0
        assert any(ds.PixelData)

    def test_cve_2026_5437_long_form_branch_uses_non_short_vr(self):
        from c_scare.transport import REGION_WHOLE_FILE
        for r in by_cve('CVE-2026-5437'):
            assert r.metadata['payload_region'] == REGION_WHOLE_FILE
        # Test 3 must use a non-short VR (OB) with reserved=0 so Orthanc
        # DicomStreamReader::HandleMetaHeader takes the 32-bit length branch.
        blob = self.BY_NAME['cve_2026_5437_03_length_arithmetic_overflow'].payload
        assert b'\x02\x00\x02\x01OB\x00\x00\xf4\xff\xff\xff' in blob

    def test_cve_2026_5441_omits_pixel_data_and_populates_07a1_100a(self):
        import io
        import pydicom
        ds = pydicom.dcmread(io.BytesIO(
            self.BY_NAME['cve_2026_5441_01_pmsct_rle1_escape_markers'].payload
        ))
        assert (0x7FE0, 0x0010) not in ds
        assert (0x07A1, 0x100A) in ds
        assert (0x07A1, 0x1011) in ds
        assert ds[0x07A1, 0x100A].value.endswith(b'\xa5\xff')

    def test_cve_2026_5443_lut_descriptor_matches_lut_data_and_wraps_32bit_size(self):
        import io
        import pydicom
        ds = pydicom.dcmread(io.BytesIO(
            self.BY_NAME['cve_2026_5443_01_palette_color_dim_overflow'].payload
        ))
        assert ds[0x0028, 0x0010].VR == 'UL'
        assert ds[0x0028, 0x0011].VR == 'UL'
        assert (int(ds.Rows) * int(ds.Columns)) & 0xFFFFFFFF == 0
        # Descriptor count (8) matches the 8 uint16 entries (16 bytes) in LUT Data.
        assert list(ds[0x0028, 0x1101].value) == [8, 0, 8]
        assert len(ds[0x0028, 0x1201].value) == 16

    def test_cve_2026_5444_pam_dimensions_fit_signed_int_and_wrap_32bit_pitch_height(self):
        blob = self.BY_NAME['cve_2026_5444_01_embedded_pam_dim_overflow'].payload
        assert b'WIDTH 65536\nHEIGHT 32768\nDEPTH 1\nMAXVAL 65535\n' in blob
        assert ((65536 * 1 * 2) * 32768) & 0xFFFFFFFF == 0

    def test_all_cve_sequence_steps_are_single_valid_pdus_with_command_group_length(self):
        from c_scare.scapy_dicom import DICOM, P_DATA_TF
        for result in ALL:
            steps = result.metadata.get('steps')
            if not steps:
                continue
            assert b''.join(steps) == result.payload, result.name
            for step in steps:
                pkt = DICOM(step)
                assert pkt.length == len(step) - 6, result.name
                if pkt.pdu_type == 0x04:
                    for pdv in pkt[P_DATA_TF].pdv_items:
                        if pdv.is_command:
                            g, e, length, gl = struct.unpack_from('<HHII', pdv.data, 0)
                            assert (g, e, length) == (0, 0, 4), result.name
                            assert gl == len(pdv.data) - 12, result.name

    def test_dcmtk_366_pixel_and_type_confusion_cves_encode_exact_triggers(self):
        from c_scare.carrier import Carrier, dataset_from_part10
        from c_scare.file import secondary_capture_carrier
        from c_scare.overlay import carry

        # CVE-2024-28130: (0028,3110) Softcopy VOI LUT Sequence as LO and
        # (0028,3010) item with (0028,3002)/(0028,3006) as LO.
        softcopy = self.BY_NAME['cve_2024_28130_softcopy_voi_lut_not_sequence'].payload
        assert b'\x28\x00\x10\x31LO' in softcopy
        inner = self.BY_NAME['cve_2024_28130_voi_lut_item_descriptor_wrong_vr'].payload
        assert b'\x28\x00\x10\x30SQ' in inner
        assert b'\x28\x00\x02\x30LO' in inner
        assert b'\x28\x00\x06\x30LO' in inner

        # CVE-2021-41689: (0008,0016)/(0008,0018) with VR US in dataset.
        du_str = dataset_from_part10(
            self.BY_NAME['cve_2021_41689_01_sop_uid_nonstring_vr_dataset'].payload)[0]
        assert du_str.startswith(b'\x08\x00\x16\x00US\x08\x00')
        assert b'\x08\x00\x18\x00US\x08\x00' in du_str

        # CVE-2025-9732: YBR_FULL + PlanarConfiguration=1 + 96B PixelData.
        ybr = self.BY_NAME['cve_2025_9732_01_ybr_full_planar1_u8_lut_branch'].payload
        assert b'YBR_FULL' in ybr
        assert b'\x28\x00\x06\x00US\x02\x00\x01\x00' in ybr

        # CVE-2025-25475 & CVE-2025-2357 preserve encapsulated transfer syntax
        # across carrier overlay.
        carrier = Carrier.from_bytes(secondary_capture_carrier())
        rle = self.BY_NAME['cve_2025_25475_02_rle_stripe_offset_past_fragment']
        jls = self.BY_NAME['cve_2025_2357_01_jpegls_truncated_sof55']
        assert carry(carrier, rle).transfer_syntax == '1.2.840.10008.1.2.5'
        assert carry(carrier, jls).transfer_syntax == '1.2.840.10008.1.2.4.80'

        # CVE-2024-24793 preamble-less variant survives dataset_from_part10 and carry().
        dup_meta = self.BY_NAME['cve_2024_24793_05_preambleless_cstore_duplicate_meta']
        stripped, meta = dataset_from_part10(dup_meta.payload)
        assert 'part10_stripped' not in meta
        assert stripped.count(b'\x02\x00\x10\x00UI') == 2
        carried_dup = carry(carrier, dup_meta)
        assert carried_dup.dataset.count(b'\x02\x00\x10\x00UI') == 2



