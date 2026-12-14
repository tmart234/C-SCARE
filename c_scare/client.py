"""
DICOM client / association session.

``DICOMSession`` is C-SCARE's stateful SCU client: it drives A-ASSOCIATE
negotiation, issues DIMSE-C/N operations (C-ECHO/STORE/FIND/GET/MOVE), and
parses the peer's responses. It is the part that holds *association* state.

Transport (the TCP connection + DICOM PDU framing) is delegated to
:class:`c_scare.dul.DICOMSocket` - the reusable Scapy ``StreamSocket``
subclass that lives in the wire-format layer so fuzzers, scanners and the rogue
SCP can share it. ``DICOMSession`` builds the association/DIMSE state machine on
top of that socket rather than re-implementing PDU I/O.

``classify_reject`` / ``reject_is_called_aet_unrecognized`` interpret an
A-ASSOCIATE-RJ into pentest-recon semantics (distinguishing a wrong Called AE
Title from a bad credential) and live here alongside their workflow consumers,
not in the protocol layer.
"""

import logging
import socket
import struct
import time
from typing import Any, Dict, List, Optional, Tuple, Union

from scapy.packet import Packet

from .scapy_dicom import (
    A_ABORT,
    A_ASSOCIATE_AC,
    A_ASSOCIATE_RJ,
    A_ASSOCIATE_RQ,
    A_RELEASE_RP,
    A_RELEASE_RQ,
    C_ECHO_RQ,
    C_FIND_RQ,
    C_GET_RQ,
    C_MOVE_RQ,
    C_STORE_RQ,
    C_STORE_RSP,
    DEFAULT_TRANSFER_SYNTAX_UID,
    DICOM,
    DICOMApplicationContext,
    DICOMImplementationClassUID,
    DICOMImplementationVersionName,
    DICOMMaximumLength,
    DICOMPresentationContextAC,
    DICOMSCPSCURoleSelection,
    DICOMTransferSyntax,
    DICOMUserIdentityResponse,
    DICOMVariableItem,
    IMPLICIT_VR_LITTLE_ENDIAN_UID,
    PATIENT_ROOT_QR_FIND_SOP_CLASS_UID,
    PATIENT_ROOT_QR_GET_SOP_CLASS_UID,
    PATIENT_ROOT_QR_MOVE_SOP_CLASS_UID,
    P_DATA_TF,
    PresentationDataValueItem,
    STATUS_PENDING,
    STATUS_PENDING_WARNINGS,
    STATUS_SUCCESS,
    VERIFICATION_SOP_CLASS_UID,
    build_presentation_context_rq,
    build_user_information,
    decode_uid,
    iter_user_info_subitems,
    iter_variable_items,
    parse_dimse_command_field,
    parse_dimse_command_us,
    parse_dimse_status,
)
from .dul import DICOMSocket
from .carrier import Carrier
from .transport import RetrieveOutcome

log = logging.getLogger("scapy.contrib.dicom")


def classify_reject(reject):
    # type: (Optional[Dict[str, int]]) -> Optional[str]
    """Map an A-ASSOCIATE-RJ ``{result, source, reason}`` to a canonical slug.

    This is what lets AE-title and credential brute force be run as *separate*
    axes: a wrong Called AE Title rejects with source 1 / reason 7
    (``called-AE-title-not-recognized``), whereas a bad credential rejects with
    a source 2 (ACSE) code — pynetdicom uses ``(2, 2, 1)`` per PS3.8 — so the
    two failure modes are distinguishable on the wire."""
    if not reject:
        return None
    source = reject.get("source")
    reason = reject.get("reason")
    table = getattr(A_ASSOCIATE_RJ, "REASON_CODES", {
        1: getattr(A_ASSOCIATE_RJ, "REASON_USER", {}),
        2: getattr(A_ASSOCIATE_RJ, "REASON_ACSE", {}),
        3: getattr(A_ASSOCIATE_RJ, "REASON_PRESENTATION", {}),
    }).get(source, {})
    return table.get(reason, "source%s-reason%s" % (source, reason))


def reject_is_called_aet_unrecognized(reject):
    # type: (Optional[Dict[str, int]]) -> bool
    """True iff the reject is specifically ``called-AE-title-not-recognized``
    (source 1, reason 7) — i.e. *this* Called AE Title is wrong. Any other
    reject means the AET was recognised and the problem lies elsewhere
    (commonly user-identity/auth), so the AET axis can be considered solved."""
    return bool(reject) and reject.get("source") == 1 and reject.get("reason") == 7


class DICOMSession:
    """Stateful DICOM SCU: association negotiation + DIMSE operations.

    Transport is delegated to :class:`~c_scare.dul.DICOMSocket`; this
    class only adds the association / DIMSE state machine on top.
    """

    def __init__(self, dst_ip: str, dst_port: int, dst_ae: str,
                 src_ae: str = "SCAPY_SCU", read_timeout: float = 10, *,
                 max_dimse_bytes: Optional[int] = 64 * 1024 * 1024,
                 max_receive_bytes: Optional[int] = 256 * 1024 * 1024,
                 max_messages: Optional[int] = 10000,
                 operation_timeout: Optional[float] = None):
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.dst_ae = dst_ae
        self.src_ae = src_ae
        self.sock = None  # type: Optional[socket.socket]
        self.stream = None  # type: Optional[DICOMSocket]
        self.assoc_established = False
        self.accepted_contexts = {}  # type: Dict[int, Tuple[str, str]]
        self.read_timeout = read_timeout
        self.max_dimse_bytes = max_dimse_bytes
        self.max_receive_bytes = max_receive_bytes
        self.max_messages = max_messages
        self.operation_timeout = read_timeout if operation_timeout is None else operation_timeout
        self._operation_deadline = None
        self._message_deadline = None
        self._received_bytes = 0
        self._received_messages = 0
        self.dataset_bytes_sent = 0
        self.last_partial_command = b''
        self.last_partial_data = b''
        self._current_message_id_counter = int(time.time()) % 50000
        self._proposed_max_pdu = 16384
        self.max_pdu_length = 16384
        self._proposed_context_map = {}  # type: Dict[int, str]
        # Populated from the A-ASSOCIATE-AC so callers (fingerprinting, AE
        # brute, credential brute) can read the *payload* of what came back,
        # not just accept/reject.
        self.peer_info = {}  # type: Dict[str, str]
        self.user_identity_response = None  # type: Optional[bytes]
        self.last_reject = None  # type: Optional[Dict[str, int]]
        # Why the last associate() failed when no A-ASSOCIATE-RJ came back
        # (connection refused, timeout, reset, malformed response). Callers
        # need this to tell "the peer said no" from "the peer never answered";
        # without it an unreachable host looks like a uniform rejection.
        self.last_error = None  # type: Optional[str]
        # SOP-class -> (scu_role, scp_role) granted by the peer in the AC's
        # Type 0x54 sub-items. A SOP class absent here was not role-negotiated.
        self.negotiated_roles = {}  # type: Dict[str, Tuple[int, int]]

    def __enter__(self):
        # type: () -> DICOMSession
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        # type: (Any, Any, Any) -> bool
        if self.assoc_established:
            try:
                self.release()
            except (socket.error, socket.timeout, OSError):
                pass
        self.close()
        return False

    def connect(self):
        # type: () -> bool
        try:
            # Delegate the TCP connection + PDU framing to the shared transport.
            self.stream = DICOMSocket.connect(
                self.dst_ip, self.dst_port, timeout=self.read_timeout,
            )
            self.sock = self.stream.ins
            return True
        except (socket.error, socket.timeout, OSError) as e:
            log.error("Connection failed: %s", e)
            self.last_error = "{}: {}".format(type(e).__name__, e)
            return False

    def send(self, pkt):
        # type: (Packet) -> None
        self.stream.send(pkt)

    def recv(self):
        # type: () -> Optional[Packet]
        try:
            deadlines = [value for value in (
                self._operation_deadline, self._message_deadline) if value is not None]
            timeout = min(deadlines) - time.monotonic() if deadlines else self.read_timeout
            if timeout <= 0:
                self.last_error = 'limit:operation_deadline'
                return None
            return self.stream.recv(timeout=timeout)
        except socket.timeout:
            return None
        except (socket.error, OSError) as e:
            log.error("Error receiving PDU: %s", e)
            return None

    def sr1(self, *args, **kargs):
        # type: (*Any, **Any) -> Optional[Packet]
        """Send one packet and receive one answer."""
        timeout = kargs.pop("timeout", self.read_timeout)
        try:
            return self.stream.sr1(*args, timeout=timeout, **kargs)
        except (socket.error, OSError) as e:
            log.error("Error in sr1: %s", e)
            return None

    def send_raw_bytes(self, raw_bytes):
        # type: (bytes) -> None
        self.sock.sendall(raw_bytes)

    def associate(self, requested_contexts=None, user_identity=None,
                  roles=None):
        # type: (Optional[Dict[str, List[str]]], Optional[Any], Optional[Dict[str, Tuple[int, int]]]) -> bool
        """Open an association.

        ``user_identity`` (a ``DICOMUserIdentity`` packet or a dict, see
        :func:`build_user_identity`) sends a Type 0x58 User Identity
        Negotiation sub-item. ``roles`` (``{sop_class_uid: (scu_role,
        scp_role)}``) sends Type 0x54 SCP/SCU Role Selection sub-items — needed
        for C-GET, where the requestor proposes ``scp_role=1`` for the storage
        SOP class so it may receive objects as Storage SCP. On a successful AC
        the AC payload is parsed into :attr:`peer_info` (application-context
        UID, implementation class UID, implementation version name), the
        granted roles into :attr:`negotiated_roles`, and any Type 0x59 server
        response into :attr:`user_identity_response`; on rejection the
        result/source/reason are stored in :attr:`last_reject`.
        """
        if not self.stream and not self.connect():
            return False

        if requested_contexts is None:
            requested_contexts = {
                VERIFICATION_SOP_CLASS_UID: [DEFAULT_TRANSFER_SYNTAX_UID]
            }

        self._proposed_context_map = {}
        self.accepted_contexts.clear()
        self.assoc_established = False
        self._operation_deadline = None
        self._message_deadline = None
        self.peer_info = {}
        self.user_identity_response = None
        self.last_reject = None
        self.last_error = None
        self.negotiated_roles = {}

        variable_items = [
            DICOMVariableItem() / DICOMApplicationContext()
        ]  # type: List[Packet]

        ctx_id = 1
        for abs_syntax, trn_syntaxes in requested_contexts.items():
            self._proposed_context_map[ctx_id] = abs_syntax
            pctx = build_presentation_context_rq(ctx_id, abs_syntax, trn_syntaxes)
            variable_items.append(pctx)
            ctx_id += 2

        user_info = build_user_information(
            max_pdu_length=self._proposed_max_pdu,
            user_identity=user_identity,
            roles=roles,
        )
        variable_items.append(user_info)

        assoc_rq = DICOM() / A_ASSOCIATE_RQ(
            called_ae_title=self.dst_ae,
            calling_ae_title=self.src_ae,
            variable_items=variable_items,
        )

        # Use send + recv rather than sr1: the association response is not a
        # DIMSE message and scapy's sr1 answer-matching does not pair the AC/RJ
        # PDU with the RQ, so it would drop the reply.
        self.send(assoc_rq)
        response = self.recv()

        if response:
            if response.haslayer(A_ASSOCIATE_AC):
                self.assoc_established = True
                self._parse_accepted_contexts(response)
                self._parse_max_pdu_length(response)
                self._parse_peer_info(response)
                self._parse_user_identity_response(response)
                self._parse_negotiated_roles(response)
                return True
            elif response.haslayer(A_ASSOCIATE_RJ):
                rj = response[A_ASSOCIATE_RJ]
                self.last_reject = {
                    "result": rj.result,
                    "source": rj.source,
                    "reason": rj.reason_diag,
                }
                log.error(
                    "Association rejected: result=%d, source=%d, reason=%d",
                    rj.result, rj.source, rj.reason_diag,
                )
                return False

        # Neither AC nor RJ: an abort, a truncated/unparseable PDU, or a
        # closed socket. Record it so callers do not read silence as rejection.
        if response is None:
            self.last_error = "no response to A-ASSOCIATE-RQ (timeout or closed)"
        else:
            self.last_error = "unexpected response to A-ASSOCIATE-RQ: {}".format(
                response.summary())
        log.error("Association failed: no valid response received")
        return False

    def _parse_peer_info(self, response):
        # type: (Packet) -> None
        """Read the AC payload — App Context UID + 0x52/0x55 sub-items — so an
        AE/recon workflow can report *what* a peer returned, not just that it
        accepted."""
        try:
            ac = response[A_ASSOCIATE_AC]
            for item in iter_variable_items(ac, 0x10):
                if item.haslayer(DICOMApplicationContext):
                    self.peer_info["application_context_uid"] = decode_uid(
                        item[DICOMApplicationContext].uid).strip()
            for sub in iter_user_info_subitems(ac, 0x52, DICOMImplementationClassUID):
                self.peer_info["implementation_class_uid"] = decode_uid(
                    sub[DICOMImplementationClassUID].uid).strip()
            for sub in iter_user_info_subitems(ac, 0x55, DICOMImplementationVersionName):
                ver_pkt = sub[DICOMImplementationVersionName]
                ver_raw = getattr(ver_pkt, "implementation_version_name", None)
                if ver_raw is None:
                    ver_raw = getattr(ver_pkt, "version_name", b"")
                self.peer_info["implementation_version_name"] = decode_uid(
                    ver_raw
                ).strip()
        except (KeyError, IndexError, AttributeError):
            pass

    def _parse_user_identity_response(self, response):
        # type: (Packet) -> None
        """Capture the Type 0x59 User Identity server-response payload, which is
        only populated when identity negotiation succeeds (PS3.7 D.3.3.7)."""
        try:
            ac = response[A_ASSOCIATE_AC]
            for sub in iter_user_info_subitems(ac, 0x59, DICOMUserIdentityResponse):
                self.user_identity_response = bytes(
                    sub[DICOMUserIdentityResponse].server_response)
                return
        except (KeyError, IndexError, AttributeError):
            pass

    def _parse_negotiated_roles(self, response):
        # type: (Packet) -> None
        """Capture the Type 0x54 SCP/SCU Role Selection items the acceptor
        echoes in the AC (PS3.7 D.3.3.4) into :attr:`negotiated_roles`. An
        acceptor that declines a role may return ``scp_role=0`` *or* omit the
        item entirely; a SOP class absent from this map was not granted."""
        try:
            ac = response[A_ASSOCIATE_AC]
            for sub in iter_user_info_subitems(ac, 0x54, DICOMSCPSCURoleSelection):
                role = sub[DICOMSCPSCURoleSelection]
                self.negotiated_roles[decode_uid(role.sop_class_uid)] = (
                    int(role.scu_role), int(role.scp_role))
        except (KeyError, IndexError, AttributeError):
            pass

    def _parse_max_pdu_length(self, response):
        # type: (Packet) -> None
        try:
            ac = response[A_ASSOCIATE_AC]
            for sub in iter_user_info_subitems(ac, 0x51, DICOMMaximumLength):
                server_max = sub[DICOMMaximumLength].max_pdu_length
                self.max_pdu_length = (
                    self._proposed_max_pdu
                    if server_max == 0
                    else min(self._proposed_max_pdu, server_max)
                )
                return
        except (KeyError, IndexError, AttributeError):
            pass
        self.max_pdu_length = self._proposed_max_pdu

    def _parse_accepted_contexts(self, response):
        # type: (Packet) -> None
        for item in iter_variable_items(response[A_ASSOCIATE_AC], 0x21):
            if not item.haslayer(DICOMPresentationContextAC):
                continue
            pctx = item[DICOMPresentationContextAC]
            ctx_id = pctx.context_id

            if pctx.result != 0:
                continue

            abs_syntax = self._proposed_context_map.get(ctx_id)
            if abs_syntax is None:
                continue

            for sub_item in pctx.sub_items:
                if sub_item.item_type != 0x40:
                    continue
                if not sub_item.haslayer(DICOMTransferSyntax):
                    continue
                ts_uid = decode_uid(sub_item[DICOMTransferSyntax].uid)
                self.accepted_contexts[ctx_id] = (abs_syntax, ts_uid)
                break

    def _get_next_message_id(self):
        # type: () -> int
        self._current_message_id_counter += 1
        return self._current_message_id_counter & 0xFFFF

    def _find_accepted_context_id(self, sop_class_uid, transfer_syntax_uid=None):
        # type: (str, Optional[str]) -> Optional[int]
        for ctx_id, (abs_syntax, ts_syntax) in self.accepted_contexts.items():
            if abs_syntax == sop_class_uid:
                if transfer_syntax_uid is None or transfer_syntax_uid == ts_syntax:
                    return ctx_id
        return None

    def c_echo(self):
        # type: () -> Optional[int]
        if not self.assoc_established:
            log.error("Association not established")
            return None

        echo_ctx_id = self._find_accepted_context_id(VERIFICATION_SOP_CLASS_UID)
        if echo_ctx_id is None:
            log.error("No accepted context for Verification SOP Class")
            return None

        msg_id = self._get_next_message_id()
        dimse_rq = bytes(C_ECHO_RQ(message_id=msg_id))

        self._send_command_and_data(echo_ctx_id, dimse_rq)
        context_id, command, _data = self._recv_dimse()
        if command is None or not self._response_matches(
            context_id, command, echo_ctx_id, msg_id, 0x8030):
            return None
        return parse_dimse_status(command)

    def c_store(self, dataset_bytes, sop_class_uid, sop_instance_uid, transfer_syntax_uid):
        # type: (bytes, str, str, str) -> Optional[int]
        if not self.assoc_established:
            log.error("Association not established")
            return None

        store_ctx_id = self._find_accepted_context_id(
            sop_class_uid,
            transfer_syntax_uid,
        )
        if store_ctx_id is None:
            log.error(
                "No accepted context for SOP %s with TS %s",
                sop_class_uid,
                transfer_syntax_uid,
            )
            return None

        msg_id = self._get_next_message_id()

        dimse_rq = bytes(C_STORE_RQ(
            affected_sop_class_uid=sop_class_uid,
            affected_sop_instance_uid=sop_instance_uid,
            message_id=msg_id,
        ))

        self._send_command_and_data(store_ctx_id, dimse_rq, dataset_bytes)

        response_context, command_bytes, _dataset_bytes = self._recv_dimse()
        if command_bytes is None or not self._response_matches(
            response_context, command_bytes, store_ctx_id, msg_id, 0x8001):
            return None
        return parse_dimse_status(command_bytes)

    # ------------------------------------------------------------------
    # Query / retrieve flows (C-FIND / C-MOVE / C-GET).
    #
    # These build on the same association + P-DATA plumbing as c_store; they
    # add the request/response *stream* handling (Pending -> Success) and
    # dataset (de)serialisation that turns the existing packet classes into
    # usable operations.
    # ------------------------------------------------------------------

    def _ctx_is_implicit_vr(self, ctx_id):
        # type: (int) -> bool
        ts = self.accepted_contexts.get(ctx_id, (None, None))[1]
        # Implicit VR LE is the default; treat an unknown/empty TS as implicit.
        return ts in (None, "", IMPLICIT_VR_LITTLE_ENDIAN_UID)

    @staticmethod
    def _encode_query(query_ds, implicit_vr):
        # type: (Any, bool) -> bytes
        """Encode a query identifier dataset to bytes in the negotiated syntax.

        Accepts a c_scare ``Dataset`` (preferred — supports private tags and
        empty return keys), a pydicom ``Dataset``, or raw ``bytes``."""
        if isinstance(query_ds, (bytes, bytearray)):
            return bytes(query_ds)
        # c_scare Dataset
        if hasattr(query_ds, "encode"):
            try:
                return query_ds.encode(implicit_vr=implicit_vr, little_endian=True)
            except TypeError:
                pass
        # pydicom Dataset fallback. Note the asymmetry: a c_scare Dataset is
        # encoded without validation, a pydicom one is not, so a query key that
        # is itself the test (an over-long value, an embedded NUL, a traversal
        # path in a matching key) is normalised on this path. Build sculpted
        # identifiers with workflows.build_query, which returns a c_scare
        # Dataset, and keep this for ordinary well-formed queries.
        from io import BytesIO  # noqa: F401  (kept for callers patching it)
        from pydicom.filewriter import write_dataset
        from pydicom.filebase import DicomBytesIO
        buf = DicomBytesIO()
        buf.is_implicit_VR = implicit_vr
        buf.is_little_endian = True
        # Deliberately unguarded: an identifier that will not encode must not
        # become an empty one. A C-FIND with an empty identifier is a valid
        # request that matches everything, so swallowing the error here turned
        # "this query could not be built" into "the archive returned the whole
        # database".
        write_dataset(buf, query_ds)
        return buf.getvalue()

    @staticmethod
    def _decode_identifier(data_bytes, implicit_vr):
        # type: (Optional[bytes], bool) -> Any
        """Decode a returned identifier dataset to a pydicom Dataset (so the
        operator can read return keys, incl. private tags). Falls back to raw
        bytes if pydicom can't parse it."""
        if not data_bytes:
            return None
        try:
            from io import BytesIO
            from pydicom.filereader import read_dataset
            return read_dataset(
                BytesIO(data_bytes),
                is_implicit_VR=implicit_vr,
                is_little_endian=True,
            )
        except Exception:
            return data_bytes

    def _send_command_and_data(self, ctx_id, command_bytes, dataset_bytes=None):
        # type: (int, bytes, Optional[bytes]) -> None
        """Send a DIMSE command PDV followed by its (chunked) data PDVs."""
        self.last_error = None
        self.dataset_bytes_sent = 0
        self._received_bytes = 0
        self._received_messages = 0
        self._message_deadline = None
        self._operation_deadline = (
            time.monotonic() + self.operation_timeout if self.operation_timeout else None)
        max_pdv_data = self.max_pdu_length - 12
        if dataset_bytes and max_pdv_data <= 0:
            raise ValueError(
                "negotiated Maximum Length leaves no room for DIMSE data")

        cmd_pdv = PresentationDataValueItem(
            context_id=ctx_id, data=command_bytes, is_command=1, is_last=1,
        )
        self.send(DICOM() / P_DATA_TF(pdv_items=[cmd_pdv]))

        if not dataset_bytes:
            return

        offset = 0
        total = len(dataset_bytes)
        while offset < total:
            chunk = dataset_bytes[offset:offset + max_pdv_data]
            is_last = 1 if (offset + len(chunk) >= total) else 0
            data_pdv = PresentationDataValueItem(
                context_id=ctx_id, data=chunk, is_command=0, is_last=is_last,
            )
            self.send(DICOM() / P_DATA_TF(pdv_items=[data_pdv]))
            offset += len(chunk)
            self.dataset_bytes_sent = offset

    def _response_matches(self, context_id, command, expected_context,
                          message_id, command_field):
        if command is None:
            return False
        if (context_id != expected_context
                or parse_dimse_command_field(command) != command_field
                or parse_dimse_command_us(command, 0x0000, 0x0120) != message_id):
            self.last_error = 'protocol:uncorrelated_response'
            return False
        return True

    def _recv_dimse(self):
        # type: () -> Tuple[Optional[int], Optional[bytes], Optional[bytes]]
        """Receive and reassemble one DIMSE message.

        Returns ``(context_id, command_bytes, dataset_bytes)``. ``dataset_bytes``
        is ``None`` when the command's Data Set Type is 0x0101 (no dataset).
        Returns ``(None, None, None)`` on timeout/abort/release."""
        cmd = bytearray()
        data = bytearray()
        ctx_id = None
        cmd_done = False
        data_done = False
        expect_data = None  # type: Optional[bool]
        self._message_deadline = time.monotonic() + self.read_timeout

        def failed(reason):
            self.last_error = reason
            self.last_partial_command = bytes(cmd[:4096])
            self.last_partial_data = bytes(data[:4096])
            self._message_deadline = None
            return None, None, None

        while True:
            if (self._operation_deadline is not None
                    and time.monotonic() >= self._operation_deadline):
                return failed('limit:operation_deadline')
            if time.monotonic() >= self._message_deadline:
                return failed('limit:message_deadline')
            pdu = self.recv()
            if pdu is None:
                return failed(self.last_error or 'protocol:incomplete_dimse')
            if pdu.haslayer(A_ABORT) or pdu.haslayer(A_RELEASE_RQ) or pdu.haslayer(A_RELEASE_RP):
                return failed('protocol:peer_terminated_dimse')
            if not pdu.haslayer(P_DATA_TF):
                return failed('protocol:unexpected_dimse_pdu')

            for pdv in pdu[P_DATA_TF].pdv_items:
                if ctx_id is None:
                    ctx_id = pdv.context_id
                if pdv.context_id != ctx_id:
                    return failed('protocol:interleaved_contexts')
                chunk = bytes(pdv.data)
                if pdv.length is not None and pdv.length != len(chunk) + 2:
                    return failed('protocol:truncated_pdv')
                self._received_bytes += len(chunk)
                if (self.max_receive_bytes is not None
                        and self._received_bytes > self.max_receive_bytes):
                    return failed('limit:operation_bytes')
                if (self.max_dimse_bytes is not None
                        and len(cmd) + len(data) + len(chunk) > self.max_dimse_bytes):
                    return failed('limit:dimse_bytes')
                if pdv.is_command:
                    if cmd_done or data:
                        return failed('protocol:command_order')
                    cmd.extend(chunk)
                    if pdv.is_last:
                        cmd_done = True
                else:
                    if not cmd_done or data_done:
                        return failed('protocol:data_order')
                    data.extend(chunk)
                    if pdv.is_last:
                        data_done = True

            if cmd_done and expect_data is None:
                if (len(cmd) < 12 or cmd[:8] != struct.pack('<HHI', 0, 0, 4)
                        or struct.unpack_from('<I', cmd, 8)[0] != len(cmd) - 12):
                    return failed('protocol:invalid_command_length')
                dst = parse_dimse_command_us(bytes(cmd), 0x0000, 0x0800)
                if dst is None:
                    return failed('protocol:missing_dataset_type')
                expect_data = dst != 0x0101

            if cmd_done and (not expect_data or data_done):
                self._received_messages += 1
                if self.max_messages is not None and self._received_messages > self.max_messages:
                    return failed('limit:operation_messages')
                self._message_deadline = None
                return ctx_id, bytes(cmd), bytes(data) if expect_data else None

    def c_find(self, query_ds, sop_class_uid=PATIENT_ROOT_QR_FIND_SOP_CLASS_UID,
               priority=0x0002):
        # type: (Any, str, int) -> List[Tuple[Optional[int], Any]]
        """Issue a C-FIND and collect the Pending->Success response stream.

        Returns a list of ``(status, identifier)`` pairs — one per Pending
        C-FIND-RSP (with its decoded identifier dataset) plus a final terminal
        status (Success/failure, identifier ``None``). The caller controls the
        return-key set via ``query_ds``: include a key with an empty value to
        request it back, omit it to leave it out."""
        if not self.assoc_established:
            log.error("Association not established")
            return []
        ctx_id = self._find_accepted_context_id(sop_class_uid)
        if ctx_id is None:
            log.error("No accepted context for SOP %s", sop_class_uid)
            return []

        implicit = self._ctx_is_implicit_vr(ctx_id)
        q_bytes = self._encode_query(query_ds, implicit)
        msg_id = self._get_next_message_id()
        cmd = bytes(C_FIND_RQ(
            affected_sop_class_uid=sop_class_uid,
            message_id=msg_id,
            priority=priority,
            data_set_type=0x0001,  # != 0x0101 -> a dataset follows
        ))
        self._send_command_and_data(ctx_id, cmd, q_bytes)

        results = []  # type: List[Tuple[Optional[int], Any]]
        while True:
            _cid, rcmd, rdata = self._recv_dimse()
            if rcmd is None or not self._response_matches(_cid, rcmd, ctx_id, msg_id, 0x8020):
                break
            status = parse_dimse_status(rcmd)
            if status in (STATUS_PENDING, STATUS_PENDING_WARNINGS):
                results.append((status, self._decode_identifier(rdata, implicit)))
                continue
            results.append((status, self._decode_identifier(rdata, implicit)))
            break
        return results

    def c_move(self, query_ds, move_destination,
               sop_class_uid=PATIENT_ROOT_QR_MOVE_SOP_CLASS_UID, priority=0x0002):
        # type: (Any, str, str, int) -> Dict[str, Any]
        """Issue a C-MOVE that redirects matched objects to ``move_destination``
        (a third AE). Returns the final status and sub-operation counts. The
        objects are delivered to the destination AE, *not* on this channel —
        that is the SSRF-adjacent primitive; retrieve them out-of-band."""
        if not self.assoc_established:
            log.error("Association not established")
            return {"status": None, "responses": []}
        ctx_id = self._find_accepted_context_id(sop_class_uid)
        if ctx_id is None:
            log.error("No accepted context for SOP %s", sop_class_uid)
            return {"status": None, "responses": []}

        implicit = self._ctx_is_implicit_vr(ctx_id)
        q_bytes = self._encode_query(query_ds, implicit)
        msg_id = self._get_next_message_id()
        dest = move_destination
        if isinstance(dest, str):
            dest = dest.encode("ascii", errors="replace")
        dest = dest[:16].ljust(16, b" ")
        cmd = bytes(C_MOVE_RQ(
            affected_sop_class_uid=sop_class_uid,
            message_id=msg_id,
            move_destination=dest,
            priority=priority,
            data_set_type=0x0001,
        ))
        self._send_command_and_data(ctx_id, cmd, q_bytes)

        responses = []  # type: List[Dict[str, Any]]
        final_status = None
        while True:
            _cid, rcmd, _rdata = self._recv_dimse()
            if rcmd is None or not self._response_matches(_cid, rcmd, ctx_id, msg_id, 0x8021):
                break
            status = parse_dimse_status(rcmd)
            counts = {
                "remaining": parse_dimse_command_us(rcmd, 0x0000, 0x1020),
                "completed": parse_dimse_command_us(rcmd, 0x0000, 0x1021),
                "failed": parse_dimse_command_us(rcmd, 0x0000, 0x1022),
                "warning": parse_dimse_command_us(rcmd, 0x0000, 0x1023),
            }
            responses.append({"status": status, **counts})
            if status not in (STATUS_PENDING, STATUS_PENDING_WARNINGS):
                final_status = status
                break
        last = responses[-1] if responses else {}
        return {
            "status": final_status,
            "completed": last.get("completed"),
            "failed": last.get("failed"),
            "warning": last.get("warning"),
            "responses": responses,
        }

    def c_get(self, query_ds, sop_class_uid=PATIENT_ROOT_QR_GET_SOP_CLASS_UID,
              priority=0x0002, strict_role=False):
        # type: (Any, str, int, bool) -> Dict[str, Any]
        """Issue a C-GET and collect the objects the SCP pushes back as C-STORE
        sub-operations on *this* association.

        The caller must have associated with both the QR-GET SOP class and
        presentation context(s) for the storage SOP class(es) of the expected
        objects. When ``strict_role`` is ``True``, the storage SCP role must
        also have been granted (propose it via ``associate(roles=...)``): on the
        first inbound C-STORE sub-operation whose storage SOP class was *not*
        granted ``scp_role=1`` in :attr:`negotiated_roles`, the association is
        aborted and the returned dict carries ``aborted=True`` with
        ``reason="scp_role_not_granted"``. The default (``False``) preserves the
        lenient behavior: objects are collected regardless of role negotiation.

        Returns the final status, sub-op counts, the granted role map, and a
        list of decoded objects (pydicom Datasets) — parse both metadata *and*
        pixels from these."""
        raw_objects = []  # type: List[Tuple[bytes, Optional[str]]]

        def _result(status, objects, aborted=False, reason=None):
            # type: (Optional[int], List[Any], bool, Optional[str]) -> Dict[str, Any]
            out = {
                "status": status,
                "objects": objects,
                # The Data Set exactly as the peer sent it, paired with the
                # transfer syntax its presentation context negotiated. A
                # decoded object cannot answer "did the archive change this?"
                # -- re-serialising it answers "what would pydicom write?".
                "raw_objects": list(raw_objects),
                "num_objects": len(objects),
                "negotiated_roles": dict(self.negotiated_roles),
                "aborted": aborted,
            }
            if reason:
                out["reason"] = reason
            return out

        if not self.assoc_established:
            log.error("Association not established")
            return _result(None, [])
        ctx_id = self._find_accepted_context_id(sop_class_uid)
        if ctx_id is None:
            log.error("No accepted context for SOP %s", sop_class_uid)
            return _result(None, [])

        implicit = self._ctx_is_implicit_vr(ctx_id)
        q_bytes = self._encode_query(query_ds, implicit)
        msg_id = self._get_next_message_id()
        cmd = bytes(C_GET_RQ(
            affected_sop_class_uid=sop_class_uid,
            message_id=msg_id,
            priority=priority,
            data_set_type=0x0001,
        ))
        self._send_command_and_data(ctx_id, cmd, q_bytes)

        objects = []  # type: List[Any]
        final_status = None
        while True:
            cid, rcmd, rdata = self._recv_dimse()
            if rcmd is None:
                break
            command_field = parse_dimse_command_field(rcmd)
            if command_field == 0x0001:
                # Inbound C-STORE-RQ sub-operation: collect the object and ack.
                if strict_role:
                    storage_uid = self.accepted_contexts.get(cid, (None, None))[0]
                    granted = self.negotiated_roles.get(storage_uid, (0, 0))[1]
                    if granted != 1:
                        log.error(
                            "Strict role: storage SCP role not granted for %s "
                            "(negotiated=%r); aborting C-GET",
                            storage_uid, self.negotiated_roles)
                        self.send(DICOM() / A_ABORT())
                        self.close()
                        return _result(None, objects, aborted=True,
                                       reason="scp_role_not_granted")
                store_implicit = self._ctx_is_implicit_vr(cid) if cid else implicit
                store_ts = (self.accepted_contexts.get(cid, (None, None))[1]
                            if cid else None)
                raw_objects.append((bytes(rdata or b''), store_ts))
                objects.append(self._decode_identifier(rdata, store_implicit))
                self._send_cstore_rsp(cid, rcmd)
                continue
            # C-GET-RSP
            if not self._response_matches(cid, rcmd, ctx_id, msg_id, 0x8010):
                break
            status = parse_dimse_status(rcmd)
            if status not in (STATUS_PENDING, STATUS_PENDING_WARNINGS):
                final_status = status
                break
        return _result(final_status, objects)

    def _send_cstore_rsp(self, ctx_id, store_rq_cmd):
        # type: (Optional[int], bytes) -> None
        """Acknowledge an inbound C-STORE sub-operation with a Success status."""
        if ctx_id is None:
            return
        sop_class = None
        sop_inst = None
        try:
            from io import BytesIO
            from pydicom.filereader import read_dataset
            cmd_ds = read_dataset(BytesIO(store_rq_cmd), is_implicit_VR=True,
                                  is_little_endian=True)
            sop_class = getattr(cmd_ds, "AffectedSOPClassUID", None)
            sop_inst = getattr(cmd_ds, "AffectedSOPInstanceUID", None)
            msg_id = int(getattr(cmd_ds, "MessageID", 1))
        except Exception:
            msg_id = 1
        rsp = C_STORE_RSP(message_id_responded=msg_id, status=STATUS_SUCCESS)
        if sop_class:
            rsp.affected_sop_class_uid = str(sop_class)
        if sop_inst:
            rsp.affected_sop_instance_uid = str(sop_inst)
        cmd_pdv = PresentationDataValueItem(
            context_id=ctx_id, data=bytes(rsp), is_command=1, is_last=1,
        )
        self.send(DICOM() / P_DATA_TF(pdv_items=[cmd_pdv]))

    def release(self):
        # type: () -> bool
        if not self.assoc_established:
            return True

        self._operation_deadline = None
        self._message_deadline = None
        release_rq = DICOM() / A_RELEASE_RQ()
        self.send(release_rq)
        response = self.recv()
        self.close()

        if response:
            return response.haslayer(A_RELEASE_RP)
        return False

    def close(self):
        # type: () -> None
        if self.stream:
            try:
                self.stream.close()
            except (socket.error, OSError):
                pass
        self.sock = None
        self.stream = None
        self.assoc_established = False
        self._operation_deadline = None
        self._message_deadline = None


# ---------------------------------------------------------------------------
# Association outcomes and retrieval
# ---------------------------------------------------------------------------
#
# These live here rather than in deliver.py because deliver.py sends payloads
# *to* a target - that is what the module is - while these read a DICOMSession's
# own record of why an association failed, and fetch objects back. Both are SCU
# operations over the session below, next to c_find/c_move/c_get.

#: Why an association attempt produced no usable result. Shared vocabulary:
#: deliver.py reports these on a failed C-STORE, retrieval on a failed fetch.
ASSOC_UNAVAILABLE = 'unavailable'   # a dependency was not importable
ASSOC_REJECTED = 'rejected'         # peer sent an A-ASSOCIATE-RJ
ASSOC_UNREACHABLE = 'unreachable'   # the TCP connection could not be made
ASSOC_REFUSED = 'refused'           # TCP connection refused
ASSOC_RESET = 'reset'               # connection reset mid-exchange
ASSOC_TIMEOUT = 'timeout'           # no answer within the timeout


def associate_failure_reason(session) -> str:
    """Why ``DICOMSession.associate`` returned ``False``.

    It collapses four outcomes into one ``False``, and they are not the same
    result: nothing listening on the port, an explicit A-ASSOCIATE-RJ, and a
    peer that went silent mid-handshake mean a dead target, a working target
    and a possibly-dying target respectively. The session records enough to
    tell them apart — ``last_reject`` for a rejection, ``last_error`` for
    everything the transport caught — so the distinction is recovered here
    rather than reported as whichever one came first in the code.
    """
    if getattr(session, 'last_reject', None):
        return ASSOC_REJECTED
    error = getattr(session, 'last_error', None) or ''
    if error.startswith('ConnectionRefusedError'):
        return ASSOC_REFUSED
    if error.startswith('ConnectionResetError'):
        return ASSOC_RESET
    if error.startswith(('timeout', 'TimeoutError', 'no response')):
        return ASSOC_TIMEOUT
    if error:
        # Some other transport failure — host unreachable, DNS, a bad bind.
        # Name the exception type so it stays triageable.
        return f'{ASSOC_UNREACHABLE}:{error.split(":")[0]}'
    return ASSOC_REJECTED


def render_retrieved(dataset_bytes, transfer_syntax, sop_class_uid=None,
                     sop_instance_uid=None):
    # type: (bytes, Optional[str], Optional[str], Optional[str]) -> bytes
    """Wrap a Data Set a peer sent back into a Part-10 file, bytes intact.

    Separated from the association so it can be tested without one, because
    what it does not do is the point. The caller compares this against what was
    sent to decide whether the *archive* altered the payload, so the Data Set
    has to arrive here and leave here unchanged.

    Re-serialising a parse instead answers a different question and answers it
    wrong. pydicom's writer drops every retired ``(gggg,0000)`` group length,
    so a payload parked in one comes back as "the receiver removed the embedded
    content" when the receiver never touched it -- the framework accusing the
    target of its own edit. Only the File Meta group is ours, and PS3.10 puts
    that outside the Data Set anyway: C-STORE transmits a Data Set, so the
    preamble and group 0002 were never the peer's to send.
    """
    carrier = Carrier.from_dataset(dataset_bytes, transfer_syntax)
    edit = carrier.edit()
    edit.set_file_meta(0x00020002, 'UI',
                       carrier.sop_class_uid or sop_class_uid or '')
    edit.set_file_meta(0x00020003, 'UI',
                       carrier.sop_instance_uid or sop_instance_uid or '')
    return edit.to_part10()


def retrieve_instance(target: Tuple[str, int],
                      sop_class_uid: str,
                      sop_instance_uid: str,
                      transfer_syntax: Optional[str] = None,
                      timeout: float = 10.0,
                      called_ae: str = 'TARGET',
                      calling_ae: str = 'ATTACKER', *,
                      study_instance_uid: Optional[str] = None,
                      series_instance_uid: Optional[str] = None) -> RetrieveOutcome:
    """Fetch one stored instance back with C-GET, on a single association.

    C-GET rather than C-MOVE because it needs no inbound listener and no AE
    registration on the target — the objects come back as C-STORE
    sub-operations on the same association. The cost is that fewer archives
    implement it; a C-MOVE path would need a Storage SCP of our own running
    and the target configured to know it.

    The SCU proposes the Storage SCP role for ``sop_class_uid``, without which
    the archive has nowhere to send the sub-operation.

    Note what the returned bytes are: the Data Set the archive sent, wrapped
    in a File Meta group here. C-GET moves Data Sets, so the 128-byte preamble
    is ours, not theirs — which is exactly why
    :func:`~c_scare.polyglot.compare_after_pipeline` reports the offset-0
    header separately from the private-element content. Everything inside the
    Data Set, though, is the peer's own bytes: the caller is asking what the
    *archive* did to the payload, and a round trip through a validating writer
    would answer for the framework instead.
    """
    try:
        import pydicom

        from .scapy_dicom import (
            DEFAULT_TRANSFER_SYNTAX_UID, STUDY_ROOT_QR_GET_SOP_CLASS_UID,
        )
    except ImportError as exc:
        return RetrieveOutcome(None, f'{ASSOC_UNAVAILABLE}:{exc.name or "scapy"}')

    if not study_instance_uid or not series_instance_uid:
        return RetrieveOutcome(None, 'no_study_series_uid')
    ts = transfer_syntax or DEFAULT_TRANSFER_SYNTAX_UID
    try:
        with DICOMSession(
            target[0], target[1], called_ae, calling_ae,
            read_timeout=timeout) as sock:
            contexts = {
                STUDY_ROOT_QR_GET_SOP_CLASS_UID: [DEFAULT_TRANSFER_SYNTAX_UID],
                sop_class_uid: [ts],
            }
            if not sock.associate(contexts,
                                  roles={sop_class_uid: (0, 1)}):
                return RetrieveOutcome(None, associate_failure_reason(sock))

            query = pydicom.Dataset()
            query.QueryRetrieveLevel = 'IMAGE'
            query.StudyInstanceUID = study_instance_uid
            query.SeriesInstanceUID = series_instance_uid
            query.SOPInstanceUID = sop_instance_uid
            result = sock.c_get(
                query, sop_class_uid=STUDY_ROOT_QR_GET_SOP_CLASS_UID)

            raw_objects = result.get('raw_objects') or []
            if not raw_objects:
                return RetrieveOutcome(
                    None, f'no_objects:status={result.get("status")}')

            for raw, store_ts in raw_objects:
                returned = Carrier.from_dataset(raw, store_ts or ts)
                if (returned.sop_instance_uid == sop_instance_uid
                        and returned.sop_class_uid == sop_class_uid):
                    return RetrieveOutcome(
                        render_retrieved(raw, store_ts or ts, sop_class_uid,
                                         sop_instance_uid), None)
            return RetrieveOutcome(None, 'no_matching_instance')
    except ConnectionRefusedError:
        return RetrieveOutcome(None, ASSOC_REFUSED)
    except ConnectionResetError:
        return RetrieveOutcome(None, ASSOC_RESET)
    except socket.timeout:
        return RetrieveOutcome(None, ASSOC_TIMEOUT)
    except Exception as exc:
        return RetrieveOutcome(None, f'error:{type(exc).__name__}')
