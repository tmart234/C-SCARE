# SPDX-License-Identifier: GPL-2.0-only
"""
Thin network delivery layer for C-SCARE attack payloads.

All attack classes generate payloads (bytes) without touching the network.
This module delivers those payloads to a target DICOM endpoint.

Two transport details matter here and are handled in one place so every
delivery path inherits them:

* **PDU framing.** A DICOM peer speaks PDUs, not TCP segments. A single
  ``recv()`` may return a fragment of one PDU or several aggregated PDUs, so
    responses are framed with :func:`~c_scare.dul.read_dul_pdu` — the
  same primitive ``DICOMSocket`` and ``server.RawSCP`` use.
* **Teardown.** Closing an associated socket outright makes the peer's DUL
  provider log a protocol error and can get the source address blocklisted.
  Every connection is torn down with an A-ABORT first.
"""

import socket
import time
from typing import List, NamedTuple, Optional, Sequence, Tuple

from .transport import DIMSE_STORE_REASONS, StoreOutcome

__all__ = [
    'CStoreOutcome',
    'CSTORE_REASONS',
    'send_pdu',
    'send_sequence',
    'send_cstore',
    'send_cstore_outcome',
]


# Why a C-STORE produced no DIMSE status. The distinction that matters to a
# caller is whether the *target* did something (and the run learned
# something) or whether the payload never got there (and the run learned
# nothing) - collapsing the two makes an undelivered payload read like a
# target that went quiet.
# The association-level reasons are named in client.ASSOC_* — that is where
# associate_failure_reason produces them, and importing them here would cost
# this module its ability to work without scapy. They are spelled out rather
# than aliased so there is one set of names, not two that must agree.
CSTORE_NO_CONTEXT = 'no_context'     # associated, but our SOP class/TS was not accepted
CSTORE_NO_STATUS = 'no_status'       # object sent, no C-STORE-RSP came back

#: Reasons that describe something the target did. The rest mean the payload
#: never reached the target's parser, so they support no conclusion about it.
#: Refused/reset/timeout are on the target side here for the same reason the
#: raw-PDU path treats them that way: against a target that answered the
#: opening smoke test, they are how a process that has died presents.
CSTORE_REASONS = DIMSE_STORE_REASONS


class CStoreOutcome(NamedTuple):
    """Deprecated two-argument constructor for the canonical store outcome.

    Existing callers may continue using ``CStoreOutcome(status, reason)``;
    new code should use :class:`c_scare.transport.StoreOutcome`.
    """
    status: Optional[int]
    reason: Optional[str]

    def to_store_outcome(self) -> StoreOutcome:
        return StoreOutcome.from_dimse(self.status, self.reason)

    @property
    def accepted(self) -> bool:
        return self.to_store_outcome().accepted

    @property
    def delivered(self) -> bool:
        return self.to_store_outcome().delivered


def _read_response(sock: socket.socket, timeout: float) -> Optional[bytes]:
    """Read exactly one framed PDU from ``sock``.

    Returns ``None`` when nothing came back (timeout or the peer closed), and
    the complete PDU otherwise.

    The ``None`` return is load-bearing: ``monitor.ProtocolMonitor`` reports a
    ``None`` response as ``network:timeout`` and a zero-length response as
    ``network:empty_response`` — two different findings. ``read_dul_pdu``
    collapses both timeout and clean EOF to ``b""``, so it is mapped back to
    ``None`` here rather than reporting an empty response the peer never sent.
    """
    try:
        from .dul import DULPDUTooLarge, read_dul_pdu
    except ImportError:
        # Scapy is unavailable; fall back to an unframed read. This keeps the
        # black-box paths working without scapy, at the cost of the PDU
        # framing guarantee above.
        try:
            return sock.recv(65536) or None
        except socket.timeout:
            return None
    try:
        return read_dul_pdu(sock, timeout=timeout) or None
    except DULPDUTooLarge as exc:
        # The declared length itself is useful protocol evidence. The caller
        # closes the connection immediately, so unread body bytes cannot
        # desynchronise a later read.
        return exc.header


def _abort_and_close(sock: socket.socket) -> None:
    """Tear down ``sock`` with an A-ABORT, then close it.

    A bare ``close()`` on an open association leaves the peer to discover the
    disconnect as a transport error; PS3.8 §9.3.8 wants an A-ABORT PDU.
    Sending one keeps the target's logs readable and avoids tripping rate
    limiters that watch for aborted connections. Best-effort — the peer may
    already be gone, which is exactly the case a crash test is trying to
    produce.
    """
    try:
        from scapy.compat import raw

        from .scapy_dicom import DICOM, A_ABORT
        sock.sendall(raw(DICOM() / A_ABORT(source=0, reason_diag=0)))
    except Exception:
        pass
    try:
        sock.close()
    except OSError:
        pass


def send_pdu(target: Tuple[str, int],
             payload: bytes,
             timeout: float = 5.0) -> Optional[bytes]:
    """Send a single PDU and return the response (or ``None`` on timeout)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(target)
        sock.sendall(payload)
        return _read_response(sock, timeout)
    finally:
        _abort_and_close(sock)


def send_sequence(target: Tuple[str, int],
                  steps: List[bytes],
                  timeout: float = 5.0,
                  expect_response: Optional[Sequence[bool]] = None,
                  step_delay: float = 0.0) -> List[Optional[bytes]]:
    """Send a sequence of PDUs on one connection, collecting responses.

    By default every step blocks for one framed PDU, which is right for a
    lock-step exchange (A-ASSOCIATE-RQ -> A-ASSOCIATE-AC).

    ``expect_response`` gives a per-step override. Steps marked ``False`` are
    fired without waiting and record ``None`` in the returned list. This is
    what a state-machine sequence wants: only the association request is
    answered one-for-one, while pipelined P-DATA-TF and a trailing A-ABORT
    draw no reply at all and would otherwise burn the full ``timeout`` each —
    turning a sub-second sequence into a multi-minute one, and spacing the
    steps so far apart the peer never sees them as a sequence.

    ``step_delay`` inserts a pause between steps for a target that needs a
    moment to advance its state machine.
    """
    responses: List[Optional[bytes]] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(target)
        for i, step in enumerate(steps):
            sock.sendall(step)
            wait = True if expect_response is None else bool(
                expect_response[i] if i < len(expect_response) else False)
            responses.append(_read_response(sock, timeout) if wait else None)
            if step_delay and i < len(steps) - 1:
                time.sleep(step_delay)
    finally:
        _abort_and_close(sock)
    return responses


def send_cstore_outcome(target: Tuple[str, int],
                        payload: bytes,
                        sop_class_uid: str,
                        sop_instance_uid: str = '1.2.3.4.5',
                        transfer_syntax: Optional[str] = None,
                        timeout: float = 5.0,
                        user_identity=None,
                        called_ae: str = 'TARGET',
                        calling_ae: str = 'ATTACKER') -> StoreOutcome:
    """Perform a DICOM C-STORE, reporting both the status and why there isn't
    one. Requires Scapy and scapy_dicom.

    This is :func:`send_cstore` with the failure reason kept instead of
    discarded. A bare status cannot distinguish these, and they call for
    opposite responses from an operator:

    * the SCP refused the association, or accepted it but not our SOP class —
      the target is working and the payload never reached a parser, so the run
      learned nothing about it and should say so;
    * the connection was refused, reset, or went silent after the object was
      sent — the target is the reason, and that is a finding;
    * scapy is not importable — the run is misconfigured, and reporting that
      as target behaviour would be a fabrication.

    ``user_identity`` (a dict / ``DICOMUserIdentity``) lets a DAST C-STORE
    attack authenticate via User Identity Negotiation first, so payload
    delivery can start from an associated state against an auth-gated SCP —
    the workflow-as-precondition synergy.

    Datasets larger than the negotiated Maximum Length are fragmented across
    multiple P-DATA-TF PDUs by :meth:`DICOMSession.c_store`, so callers do not
    need to pre-chunk large payloads.
    """
    try:
        from .client import DICOMSession, associate_failure_reason
        from .scapy_dicom import DEFAULT_TRANSFER_SYNTAX_UID
    except ImportError as exc:
        return StoreOutcome.from_dimse(
            None, f'unavailable:{exc.name or "scapy"}')

    ts = transfer_syntax or DEFAULT_TRANSFER_SYNTAX_UID
    session = None

    def payload_sent():
        return getattr(session, 'dataset_bytes_sent', 0) > 0

    try:
        session = DICOMSession(
            target[0], target[1], called_ae, calling_ae,
            read_timeout=timeout)
        if not session.associate({sop_class_uid: [ts]},
                                 user_identity=user_identity):
            return StoreOutcome.from_dimse(
                None, associate_failure_reason(session), reached_parser=False)

        # c_store() returns None for "no presentation context was accepted"
        # and for "no C-STORE-RSP came back". The accepted-context table
        # distinguishes the negotiation outcome from a possible crash.
        status = session.c_store(payload, sop_class_uid, sop_instance_uid, ts)
        if status is not None:
            return StoreOutcome.from_dimse(status)
        negotiated = any(
            abs_syntax == sop_class_uid and ts_syntax == ts
            for abs_syntax, ts_syntax in session.accepted_contexts.values())
        return StoreOutcome.from_dimse(
            None, (getattr(session, 'last_error', None) or CSTORE_NO_STATUS)
            if negotiated else CSTORE_NO_CONTEXT, reached_parser=payload_sent())
    except ConnectionRefusedError:
        return StoreOutcome.from_dimse(None, 'refused', reached_parser=payload_sent())
    except ConnectionResetError:
        return StoreOutcome.from_dimse(None, 'reset', reached_parser=payload_sent())
    except socket.timeout:
        return StoreOutcome.from_dimse(None, 'timeout', reached_parser=payload_sent())
    except Exception as exc:
        # Anything left is a fault in this tool or an unmodelled transport
        # error. Naming the type keeps it triageable instead of silently
        # becoming an absent response.
        return StoreOutcome.from_dimse(None, f'error:{type(exc).__name__}')
    finally:
        if session is not None:
            try:
                if getattr(session, 'assoc_established', False):
                    session.release()
            except Exception:
                pass
            finally:
                try:
                    session.close()
                except Exception:
                    pass


def send_cstore(target: Tuple[str, int],
                payload: bytes,
                sop_class_uid: str,
                sop_instance_uid: str = '1.2.3.4.5',
                transfer_syntax: Optional[str] = None,
                timeout: float = 5.0,
                user_identity=None,
                called_ae: str = 'TARGET',
                calling_ae: str = 'ATTACKER') -> Optional[int]:
    """Perform a DICOM C-STORE and return the DIMSE status, or ``None``.

    The status-only view of :func:`send_cstore_outcome`, kept because it is
    the published signature. Prefer the outcome form where the difference
    between "rejected" and "never delivered" matters, which for anything
    reporting results is always.
    """
    return send_cstore_outcome(
        target, payload, sop_class_uid, sop_instance_uid,
        transfer_syntax=transfer_syntax, timeout=timeout,
        user_identity=user_identity, called_ae=called_ae,
        calling_ae=calling_ae).status
