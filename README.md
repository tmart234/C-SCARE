# C-SCARE

**DICOM Security Testing Framework** — black-box DAST, grey-box fuzzing, and scripted pentest workflows for DICOM implementations.

C-SCARE surgically crafts malformed DICOM files, datasets, and network traffic to probe PACS servers, viewers, and medical-device software.

## Capabilities at a glance

C-SCARE is organised around *who* you test and *how* you test it. In DICOM,
the Service Class User (SCU) requests an operation and the Service Class
Provider (SCP) performs it. These are service roles: during C-GET, for example,
the requesting peer also receives objects as a Storage SCP.

|                       | **Pentest workflows** | **DAST** (black-box) | **Fuzzing** (grey-box) |
|-----------------------|-----------------------|----------------------|------------------------|
| **What it does**      | Establish association state, inspect negotiation, and exercise query/retrieve | Deliver crafted payloads and observe target behavior | Explore instrumented targets with coverage-guided mutation |
| **Quantified**        | **5** workflows (W1–W5) | **11** attack categories · **282** payloads · **47** CVEs reproduced (DCMTK, GDCM, Orthanc, pydicom, dcm4che) | **10** targets · **2** engines · **3** sanitizers |
| **Examples**          | AE-title discovery, User Identity checks, C-FIND, C-GET, C-MOVE | Parser, protocol, negotiation, memory, traversal, injection, CVE and regression cases | AFL++ file/parser targets, AFLNet stateful network targets, QEMU, SAND |
| **Targets**           | SCP and SCU | SCP (server) and SCU (client, via rogue server) | SCP (file/parser/network) and SCU (experimental) |
| **Instrumentation**   | Not required | Not required; optional target-process and sanitizer monitoring | Compile-time instrumentation or supported QEMU binary instrumentation |
| **Engine**            | C-SCARE sessions and responders | C-SCARE catalog, transports, and monitors | AFL++ / AFLNet; C-SCARE configures harnesses and replays evidence |
| **CLI**               | `c-scare wf …` | `c-scare --ip … --category …` / `c-scare rogue …` | `c-scare greybox run / triage …` |
| **Output**            | Console observations; SARIF for supported finding adapters, such as strict C-GET | Console verdicts and optional SARIF v2.1.0 | AFL artifacts, campaign provenance, and SARIF triage |
| **Guide**             | [docs/workflows.md](docs/workflows.md) | [docs/dast.md](docs/dast.md) | [docs/fuzzing.md](docs/fuzzing.md) |

> AFL++ and AFLNet own coverage feedback and the fuzzing loop. C-SCARE supplies
> seeds, dictionaries, target profiles, delivery, monitors, and replay/triage.
> Its catalog mutations and bounded `live_fuzz` probes do not constitute a
> coverage-guided engine.

## Architecture

The CLI selects an execution path; shared DICOM primitives support each path
without forcing workflows or fuzzing through the static catalog. The main
boundaries are **object construction**, **protocol delivery**, and
**evidence evaluation**.

```mermaid
flowchart LR
    CLI["CLI / Python API"]

  subgraph PREP["DICOM preparation"]
    SOURCE["DICOM files / datasets"]
    PYDICOM["pydicom<br/>semantic parsing + valid baselines"]
    PAYLOADS["Catalog payloads + carriers<br/>C-SCARE encoders and byte edits"]
    SEEDS["Seed corpus + target profiles"]
    SOURCE --> PYDICOM --> PAYLOADS
    SOURCE -->|"byte-preserving path"| PAYLOADS
    PAYLOADS --> SEEDS
  end

  subgraph MODES["Testing paths"]
    WF["Pentest workflows<br/>AE / identity / query / retrieve"]
    DAST["DAST<br/>parser / protocol / CVE cases"]
    GREY["Grey-box harnesses<br/>AFL++ / AFLNet"]
  end

  CLI --> WF & DAST & GREY
  PAYLOADS --> DAST
  SEEDS --> GREY

  WF --> DIMSE["DIMSE / raw PDUs<br/>Scapy + bounded DUL"]
  WF --> ROGUE["Rogue SCP / responders"]
  DAST --> DIMSE & ROGUE
  DAST --> WEB["DICOMweb<br/>STOW-RS / WADO-RS"]

  DIMSE & ROGUE & WEB --> LIVE["Live targets<br/>SCP / SCU / DICOMweb"]
  GREY --> NATIVE["Instrumented targets<br/>file / network / client"]

  LIVE --> MONITORS["Protocol / process monitors"]
  NATIVE --> TRIAGE["Replay / sanitizer triage"]
  MONITORS & TRIAGE --> RESULTS["Verdicts and reports<br/>console / SARIF"]
```

### Shared layers

- **Crafting:** [c_scare/element.py](c_scare/element.py),
  [c_scare/pixel.py](c_scare/pixel.py), and [c_scare/file.py](c_scare/file.py)
  encode datasets, fragments, and Part-10 files. The catalog declares each
  case's intended malformation and delivery requirements.
- **Delivery:** [c_scare/scapy_dicom.py](c_scare/scapy_dicom.py) defines PDU and
  DIMSE packets; [c_scare/dul.py](c_scare/dul.py) bounds stream reads;
  [c_scare/client.py](c_scare/client.py) manages associations and operations.
  [c_scare/transport.py](c_scare/transport.py) separates storage acceptance,
  delivery evidence, and retrieval outcomes across DIMSE and DICOMweb.
- **Evidence:** [c_scare/monitor.py](c_scare/monitor.py) evaluates protocol,
  process, sanitizer, and payload-retention observations.
  [c_scare/results.py](c_scare/results.py) distinguishes `finding`, `clean`,
  `inconclusive`, and `tool_error`. Failed setup is not a clean test, and
  storing opaque bytes is not proof of their execution.

Transport choice changes the test: **C-STORE transmits a Data Set**, without
the Part-10 preamble or File Meta Information; **STOW-RS posts a complete file**.
Preamble-resident tests therefore need whole-file delivery or a file/media
import path. The logical media path uses `c-scare media` separately from live
network delivery; physical ISO/UDF mastering is outside its scope.

### How we use pydicom

**pydicom is a core dependency for DICOM semantics and selected valid-object
operations. It is not C-SCARE's network stack or coverage-guided fuzzer.**

| Use | Responsibility and boundary |
|---|---|
| Parse and interpret | Read existing objects, identify transfer syntaxes, resolve tags/VRs/UIDs, and decode query/retrieve datasets. This supplies semantic information, not a security verdict. |
| Construct ordinary objects | Use pydicom's writer for selected baseline images, seeds, and ordinary identifiers. Malformed datasets use C-SCARE's controlled encoders instead of relying on a conformant writer to retain invalid structure. |
| Corrupt a parsed dataset | [c_scare/corruptor.py](c_scare/corruptor.py) reads through pydicom and applies overrides with C-SCARE's encoder. This is semantic reconstruction, not a promise to preserve every original byte. |
| Preserve a real carrier | [c_scare/carrier.py](c_scare/carrier.py) scans original bytes and [c_scare/overlay.py](c_scare/overlay.py) splices an attack into them. Untouched spans are not round-tripped through pydicom's writer, which could normalize order, duplicates, or lengths. |
| Build logical media | [c_scare/fileset.py](c_scare/fileset.py) delegates valid DICOMDIR hierarchy and offset generation to `pydicom.fileset.FileSet`, then adds profile checks and explicit multi-file mutations. |
| Validate framework output | Tests compare ordinary encodings with pydicom and use pynetdicom as an independent protocol peer. Successfully parsing a malformed object, especially through recovery behavior, does not prove conformance or vulnerability. |

This distinction also matters on retrieval: C-GET retains the peer's original
Data Set bytes alongside decoded objects. Payload-retention checks compare the
effective sent artifact with returned bytes/values, not with a pydicom rewrite
mistaken for the archive's output. **pynetdicom is a test-extra dependency, not
the runtime DIMSE transport.**

### Pentest workflows

The issuer workflows reuse `DICOMSession`; responders exercise the opposite
role through `RawSCP` and `WorkflowResponder`.

| Workflow | What it exercises |
|---|---|
| `wf ae-brute` (W1) | Called AE Title discovery and inspection of accepted association identity/version information. |
| `wf cred-brute` (W2) | User Identity Negotiation with a baseline probe to distinguish association acceptance from evidence of credential validation. |
| `wf find` (W3) | C-FIND matching and return keys, including crafted identifiers and private tags. |
| `wf get` (W4) | C-GET retrieval with inbound C-STORE sub-operations and Storage SCP role negotiation. |
| `wf move` (W5) | C-MOVE delivery to a selected destination AE, using the target's destination configuration. |
| `wf respond` / `rogue` | SCP-side responses and malformed server behavior for testing a connecting SCU. |

Role negotiation and association acceptance are not authorization decisions.
Strict C-GET reports an authorization bypass only with the asserted
`--expect-auth-required` policy and evidence of unauthenticated disclosure.
See [docs/workflows.md](docs/workflows.md) for commands and interpretation.

### DAST categories

The static catalog covers several different boundaries; delivery must reach
the boundary named by the case.

| Boundary | Representative categories and probes |
|---|---|
| Dataset and image handling | `parser`, `memory`, `logic`: VR/length errors, sequences, fragments, dimensions, and semantic mismatches. |
| Storage and downstream consumers | `storage_abuse`, `path_traversal`, `command_injection`: storage pressure, identity/path handling, and unsafe use of dataset fields. |
| Network negotiation and state | `protocol`, `negotiation`, `state_machine`, `dimse_n`: malformed PDUs, user-information items, sequencing, and normalized services. |
| Targeted and regression cases | `cve`, `fuzzer_regression`: CVE-specific probes, structural trigger seeds, and saved AFL-derived cases. Fidelity and prerequisites are case-specific, not a blanket reproduction guarantee. |
| Generated probes | `fuzz_packet` sends framed command variants; `live_fuzz` runs a separately selected randomized association probe. |

`--cstore-file` overlays dataset-shaped cases onto a known-good object;
`--cstore-smoke` checks the selected storage path first. `--dry-run` avoids
network delivery, `--max-associations` bounds connection churn, and
`--allow-availability` gates the named availability categories. Other categories
can still crash a target or write data: use an authorized, isolated test
environment. See [docs/dast.md](docs/dast.md) for delivery and monitoring details.

### Grey-box strategies

| Strategy | When and how it is used |
|---|---|
| AFL++ compile-time instrumentation | File, parser, image, and product harnesses provide fast coverage feedback; supported harnesses can add dictionaries and CmpLog assistance. |
| AFLNet stateful network fuzzing | Mutate recorded DICOM message sequences against instrumented SCPs, using protocol-state feedback as well as code coverage. |
| QEMU binary instrumentation | Exercise supported prebuilt targets without recompiling them, through the QEMU harness. |
| SAND sanitizer workers | Separate the coverage-instrumented loop from sanitizer workers; replay suspicious inputs for ASan/UBSan/MSan evidence. Leak checks also require queue inputs and a completed exit-time scan. |
| Experimental SCU desocketing | Supply server-response bytes to an instrumented client through stdin and an explicit Linux preload shim. The chosen shim requires independent validation. |

[c_scare/profiles.py](c_scare/profiles.py) and
[scripts/profile_lib.sh](scripts/profile_lib.sh) consume declarative target
profiles for binary arguments, DICOM identities, seeds, and replay settings.
Seeds come from valid baselines, catalog cases, and captured exchanges.
[c_scare/greybox.py](c_scare/greybox.py) replays saved inputs and evaluates
target evidence; [scripts/campaign.sh](scripts/campaign.sh) records provenance
and stop-rule metrics. Recompiled targets must match the intended product
source/configuration for results to be meaningful. See
[docs/fuzzing.md](docs/fuzzing.md) for setup, target profiles, and limitations.

### Module reference

A per-module breakdown of the `c_scare` package lives in [c_scare/README.md](c_scare/README.md).
The Parts 1-15 ownership and gap matrix lives in
[docs/standard_coverage.md](docs/standard_coverage.md).

## Quick start

C-SCARE requires Python 3.10 or newer. It is not published on PyPI — install it from source:

```bash
git clone https://github.com/tmart234/C-SCARE
cd C-SCARE
pip install -e .            # core install: pydicom + scapy + PyYAML
pip install -e ".[test]"    # pytest + pynetdicom + standards test oracles
```

Grey-box harness launches and profile-based network triage require an editable
source checkout: the shell scripts, target profiles, and native toolchains are
not included in the Python wheel. A wheel supports the Python DAST, media,
workflow, and explicit-command file-triage APIs.

The grey-box fuzzing toolchain additionally needs the git submodules and a DCMTK build — see [docs/fuzzing.md](docs/fuzzing.md):

```bash
git submodule update --init   # AFL++, AFLNet, DCMTK
scripts/build_dcmtk.sh        # build DCMTK (AFL++ afl-clang-fast + AFLNet afl-gcc, ASan)
```

Then pick a pillar:

```bash
# DAST — run the attack catalog against a live server
c-scare --ip 127.0.0.1 --port 4242 --ae-title ORTHANC --category cve --sarif cve.sarif

# Media — build and inspect a logical STD-GEN-CD File-set
c-scare media build ./media ./input-dicom
c-scare media inspect ./media
c-scare media attacks ./media ./media-attacks

# Pentest workflow — brute Called AE Titles and read each accepted AET's AC payload (W1)
c-scare wf --ip 127.0.0.1 --port 4242 ae-brute --aets PACS,RADIOLOGY_BACKUP_2017

# Grey-box fuzzing — drive AFL++ against dcm2pnm
c-scare greybox run file
```

(`python -m c_scare …` is equivalent to the `c-scare` console command.)

## License

GPL-2.0-only
