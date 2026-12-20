# Module reference

The `c_scare` package. See the [project README](../README.md) for an overview and the [docs/](../docs) guides for usage.

| Module | Purpose |
|--------|---------|
| `element.py` | Dataset/Element building with Scapy-style `/` chaining |
| `corruptor.py` | pydicom bridge — read with pydicom, re-emit *invalid* with our encoder |
| `carrier.py` | A real DICOM object held as the bytes it was stored as — scan a Data Set structurally, splice edits into it, and hand back a file. Knows nothing about attacks; also used by the C-GET retrieval path |
| `overlay.py` | Render one catalog attack onto a carrier, or stamp clean companion carriers with one shared volume identity — the seam between `attacks.py` and `carrier.py`. Driven by an attack's declared metadata, so adding an attack never means editing it |
| `pixel.py` | Encapsulated pixel data with fragment-level control + Scapy layers |
| `file.py` | Part 10 file handling (preamble, meta header, transfer syntax via `pydicom.uid.UID`) |
| `fileset.py` | pydicom-backed logical File-set/DICOMDIR build, inspection, profile checks, and targeted media mutations |
| `scapy_dicom.py` | Declarative Scapy `Packet`/`Field` definitions for DICOM PDUs and DIMSE-C/N, plus byte builders and dissection helpers. It contains no sockets, deadlines, or process-global route changes |
| `dul.py` | Bounded DICOM Upper Layer stream transport — `DICOMSocket`, one-PDU framing, monotonic read deadlines, and receive-size limits |
| `client.py` | `DICOMSession` — stateful SCU client (association + DIMSE), delegating stream transport to `dul.DICOMSocket`; plus the A-ASSOCIATE-RJ recon helpers `classify_reject` / `reject_is_called_aet_unrecognized` |
| `server.py` | `RawSCP` rogue server for fuzzing clients (SCU) |
| `results.py` | Shared `AttackResult`/`AttackVerdict` model plus console and SARIF rendering |
| `attacks/` | Static attack catalog + seed generators (one submodule per attack class, re-exported by `attacks/__init__.py`; see `attacks/README.md`) — byte attacks expose `AttackResult`; `FileSetAttacks` exposes multi-file media recipes |
| `workflows.py` | SCU-side attack workflows (issuer) — `ae_brute()`, `cred_brute()`, `build_query()`; query/retrieve flows (`c_find`/`c_get`/`c_move`) live on `DICOMSession` |
| `responders.py` | SCP-side workflow responders (exercise an SCU client) — `accept_association()`, DIMSE RSP builders, `WorkflowResponder` |
| `deliver.py` | Black-box delivery — `send_pdu()`, `send_sequence()`, `send_cstore()` (optional `user_identity=` to authenticate first). Responses use `dul.read_dul_pdu()` so exactly one bounded PDU comes back, and every connection is torn down with an A-ABORT rather than a bare close |
| `transport.py` | Protocol-neutral store/retrieve adapters. `StoreOutcome` records acceptance, parser reachability, protocol status, and failure reason; `RetrieveOutcome` records returned bytes or why retrieval did not complete |
| `greybox.py` | Grey-box bridge — launches AFL++/AFLNet harnesses, triages crashes to SARIF |
| `monitor.py` | Crash/anomaly detection — sanitizer, protocol and process-health monitors |
| `runner.py` | CLI (`c-scare` / `python -m c_scare`) |

## Result contracts

`AttackResult.verdict` is the source of truth for execution outcomes:

- `finding`: the target produced evidence that matches the test's finding condition.
- `clean`: the test executed and produced no finding.
- `inconclusive`: the test did not produce enough evidence, including inventory-only, dry-run, undelivered, and unavailable-retrieval cases.
- `tool_error`: C-SCARE or its replay infrastructure failed.

`sent_payload` retains the effective delivered artifact for retrieval checks.
SARIF carries `sent_sha256`, `delivered_identity`, and per-step
`sequence_evidence` when applicable. Monitor reports retain inconclusive and
tool-error explanations as well as detections. SARIF result kinds distinguish
`fail`, `pass`, and `review`, and invocation notifications describe tool errors.

The nullable `AttackResult.success` attribute remains as a compatibility view:
`True` maps to `finding`, `False` to `tool_error`, and `None` to
`inconclusive`. New code must use `verdict`, because the legacy view cannot
distinguish `clean` from `inconclusive`.

Transport adapters return `transport.StoreOutcome` and
`transport.RetrieveOutcome`. `StoreOutcome` keeps protocol status separate
from whether the archive accepted the object and whether the payload was
proven to reach its parser. `deliver.CStoreOutcome(status, reason)` remains a
deprecated two-field tuple for existing callers; adapters normalize it before
returning an outcome.
