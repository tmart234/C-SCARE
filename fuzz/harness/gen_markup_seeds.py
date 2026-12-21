#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Markup seed corpus for the AFL++ xml2dcm / json2dcm file targets.

Emits DICOM XML (DCMTK dcm2xml shape) and DICOM JSON (PS3.18 JSON Model)
seeds into the target profile's seed directory. The corpus is deliberately
small: a shallow baseline plus deeply nested Sequence-of-Item trees that
steer the recursive parsers (ofstd XMLNode::ParseXMLElement for xml2dcm,
the DICOM JSON reader for json2dcm) toward their recursion limits — the
bug class behind CVE-2026-44036 (xml2dcm) and CVE-2026-44037 (DICOM JSON).

Pure text generation: no pydicom needed, so this runs anywhere the other
seed generators can. Seeds are inert scaffolding, not payloads.
"""
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from c_scare.profiles import load_profile  # noqa: E402

# Depths bracket the recursion limits a hardened parser is expected to
# enforce; the mutator explores between and beyond them.
NESTING_DEPTHS = (8, 32, 128)

_XML_HEADER = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'


def _xml_baseline() -> str:
    return (
        _XML_HEADER
        + "<dcmxml>\n"
        + "  <file-meta>\n"
        + '    <element tag="0002,0000" vr="UL" vm="1" '
        + 'name="FileMetaInformationGroupLength">54</element>\n'
        + '    <element tag="0002,0001" vr="OB" vm="1" '
        + 'name="SourceApplicationEntityTitle"/>\n'
        + '    <element tag="0002,0010" vr="UI" vm="1" '
        + 'name="TransferSyntaxUID">1.2.840.10008.1.2.1</element>\n'
        + "  </file-meta>\n"
        + "  <dataset>\n"
        + '    <element tag="0010,0010" vr="PN" vm="1" name="PatientName">'
        + "<personname><alphabetic>Markup^Seed</alphabetic></personname>"
        + "</element>\n"
        + '    <element tag="0010,0020" vr="LO" vm="1" name="PatientID">'
        + "0001</element>\n"
        + "  </dataset>\n"
        + "</dcmxml>\n"
    )


def _xml_nested(depth: int) -> str:
    """A Sequence-of-Item chain nested ``depth`` levels deep."""
    parts = [_XML_HEADER, "<dcmxml>\n  <dataset>\n"]
    indent = "    "
    for _ in range(depth):
        parts.append(
            f'{indent}<element tag="0040,0275" vr="SQ" vm="1" '
            f'name="RequestedProcedureSequence"><sequence><item>\n')
        indent += "  "
    parts.append(
        f'{indent}<element tag="0010,0010" vr="PN" vm="1" name="PatientName">'
        "<personname><alphabetic>Nested^Seed</alphabetic></personname>"
        "</element>\n")
    for _ in range(depth):
        indent = indent[:-2]
        parts.append(f"{indent}</item></sequence></element>\n")
    parts.append("  </dataset>\n</dcmxml>\n")
    return "".join(parts)


def _json_baseline() -> dict:
    return {
        "00080016": {"vr": "UI",
                     "Value": ["1.2.840.10008.5.1.4.1.1.7"]},
        "00100010": {"vr": "PN", "Value": [{"Alphabetic": "Markup^Seed"}]},
        "00100020": {"vr": "LO", "Value": ["0001"]},
    }


def _json_nested(depth: int) -> dict:
    """A Sequence-of-Item chain nested ``depth`` levels deep (PS3.18)."""
    leaf = {"00100010": {"vr": "PN",
                         "Value": [{"Alphabetic": "Nested^Seed"}]}}
    node = leaf
    for _ in range(depth):
        node = {"00400275": {"vr": "SQ", "Value": [node]}}
    return node


def _write(path: Path, data: str, label: str) -> None:
    path.write_text(data, encoding="utf-8")
    print(f"  wrote {path.relative_to(REPO_ROOT)} ({len(data)} bytes) [{label}]")


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    target = argv[0] if argv else "xml2dcm"
    profile = load_profile(target)
    out_dir = Path(profile.seeds_dir) if profile.seeds_dir else REPO_ROOT / "fuzz" / "seeds" / target
    out_dir.mkdir(parents=True, exist_ok=True)

    if target == "xml2dcm":
        _write(out_dir / "markup_baseline.xml", _xml_baseline(), "baseline")
        for depth in NESTING_DEPTHS:
            _write(out_dir / f"markup_nested_{depth}.xml",
                   _xml_nested(depth), f"nested SQ depth={depth}")
    elif target == "json2dcm":
        _write(out_dir / "markup_baseline.json",
               json.dumps(_json_baseline(), indent=2) + "\n", "baseline")
        for depth in NESTING_DEPTHS:
            _write(out_dir / f"markup_nested_{depth}.json",
                   json.dumps(_json_nested(depth), indent=2) + "\n",
                   f"nested SQ depth={depth}")
    else:
        raise SystemExit(
            f"gen_markup_seeds.py: target {target!r} is not a markup target "
            "(expected xml2dcm or json2dcm)")
    print(f"markup seed corpus ready in {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
