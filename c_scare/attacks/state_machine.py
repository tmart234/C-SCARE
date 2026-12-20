# SPDX-License-Identifier: GPL-2.0-only
from ._common import *

from ._injection import _injection_base_dataset
from .protocol import ProtocolAttacks

# =============================================================================
# State Machine Attacks - DICOM state machine (Sta1-Sta13) violations
# =============================================================================

class StateMachineAttacks:
    """
    Attacks targeting the DICOM state machine (PS3.8 Chapter 9).

    Pure payload generators — no network I/O. Each method returns an
    AttackResult whose ``payload`` is the complete PDU bytes. Multi-step
    sequences store individual PDUs in ``metadata['steps']``.
    Use ``deliver.send_pdu`` or ``deliver.send_sequence`` to deliver.
    """

    @staticmethod
    def pdata_before_assoc() -> AttackResult:
        """P-DATA-TF before association (Sta1 violation)."""
        pdu_bytes = ProtocolAttacks.pdata_without_association().payload
        return AttackResult(
            name='pdata_before_assoc',
            category='state_machine',
            payload=pdu_bytes,
            description='P-DATA-TF in Sta1 (should only accept A-ASSOCIATE-RQ)',
            expected_behavior='Target should abort or ignore',
            metadata={
                'state': 'Sta1', 'reference': 'PS3.8 Table 9-10',
                'bug_class': 'unassociated-data',
            },
        )

    @staticmethod
    def release_before_assoc() -> AttackResult:
        """A-RELEASE-RQ before association."""
        pkt = DICOM() / A_RELEASE_RQ()
        pdu_bytes = raw(pkt)
        return AttackResult(
            name='release_before_assoc',
            category='state_machine',
            payload=pdu_bytes,
            description='A-RELEASE-RQ in Sta1',
            expected_behavior='Target should abort',
            metadata={
                'state': 'Sta1', 'reference': 'PS3.8 Table 9-10',
                'bug_class': 'unassociated-release',
            },
        )

    @staticmethod
    def double_association() -> AttackResult:
        """Two A-ASSOCIATE-RQ (second should fail)."""
        assoc_result = ProtocolAttacks.double_association()
        steps = assoc_result.metadata['steps']
        return AttackResult(
            name='sm_double_association',
            category='state_machine',
            payload=assoc_result.payload,
            description='Second A-ASSOCIATE-RQ in Sta6',
            expected_behavior='Target should abort on second RQ',
            metadata={'steps': steps},
        )

    @staticmethod
    def release_then_pdata() -> AttackResult:
        """A-RELEASE-RQ followed by P-DATA-TF."""
        assoc_result = ProtocolAttacks.double_association()
        assoc_pdu = assoc_result.metadata['steps'][0]

        release_pdu = raw(DICOM() / A_RELEASE_RQ())
        cmd = C_ECHO_RQ(message_id=1)
        pdv = PresentationDataValueItem(
            context_id=1,
            is_last=1, is_command=1,
            data=raw(cmd),
        )
        pdata_pdu = raw(DICOM() / P_DATA_TF(pdv_items=[pdv]))

        steps = [assoc_pdu, release_pdu, pdata_pdu]
        return AttackResult(
            name='release_then_pdata',
            category='state_machine',
            payload=assoc_pdu + release_pdu + pdata_pdu,
            description='P-DATA-TF after A-RELEASE-RQ',
            expected_behavior='Target should abort',
            metadata={'steps': steps},
        )

    @staticmethod
    def incomplete_fragment() -> AttackResult:
        """Partial P-DATA marked as 'not last', then close."""
        assoc_result = ProtocolAttacks.double_association()
        assoc_pdu = assoc_result.metadata['steps'][0]

        pdv = PresentationDataValueItem(
            context_id=1,
            is_last=0, is_command=0,  # Not last, not command
            data=b'partial data here',
        )
        pdata = raw(DICOM() / P_DATA_TF(pdv_items=[pdv]))

        steps = [assoc_pdu, pdata]
        return AttackResult(
            name='incomplete_fragment',
            category='state_machine',
            payload=assoc_pdu + pdata,
            description='Partial P-DATA-TF then close',
            expected_behavior='Target should handle incomplete transfer',
            metadata={'steps': steps},
        )

    # -------------------------------------------------------------------------
    # Post-teardown transitions: bytes that arrive after the association is over
    # -------------------------------------------------------------------------

    @staticmethod
    def _assoc_pdu() -> bytes:
        return raw_associate_rq(
            'STORESCP', 'C-SCARE-FZ', VERIFICATION_SOP_CLASS_UID)

    @staticmethod
    def _echo_pdata(message_id: int = 1, context_id: int = 1,
                    is_last: int = 1, is_command: int = 1) -> bytes:
        pdv = PresentationDataValueItem(
            context_id=context_id, is_last=is_last, is_command=is_command,
            data=raw(C_ECHO_RQ(message_id=message_id)),
        )
        return raw(DICOM() / P_DATA_TF(pdv_items=[pdv]))

    @staticmethod
    def _abort_pdu(source: int = 0, reason: int = 0) -> bytes:
        return raw(DICOM() / A_ABORT(source=source, reason_diag=reason))

    @classmethod
    def abort_then_pdata(cls) -> AttackResult:
        """Keep sending after A-ABORT.

        A-ABORT returns both sides to Sta1 immediately (PS3.8 9.2.3), so the
        P-DATA-TF that follows belongs to no association. A target that keeps
        the connection's parsing context alive after abort processes it
        anyway.
        """
        steps = [cls._assoc_pdu(), cls._abort_pdu(), cls._echo_pdata()]
        return AttackResult(
            name='sm_abort_then_pdata',
            category='state_machine',
            payload=b''.join(steps),
            description='P-DATA-TF sent after the requestor issues A-ABORT',
            expected_behavior='Target must discard the connection at A-ABORT and '
                              'process nothing that follows',
            metadata={'steps': steps, 'state': 'Sta1 after abort',
                      'reference': 'PS3.8 9.2.3',
                      'bug_class': 'post-abort-processing'},
        )

    @classmethod
    def pdata_after_release_rp(cls) -> AttackResult:
        """Data after release is complete."""
        steps = [cls._assoc_pdu(), raw_release_rq(), cls._echo_pdata(message_id=2)]
        return AttackResult(
            name='sm_pdata_after_release_rp',
            category='state_machine',
            payload=b''.join(steps),
            description='P-DATA-TF after A-RELEASE-RQ, i.e. once release is under way',
            expected_behavior='Target should abort rather than service data during '
                              'or after release (Sta7/Sta13)',
            metadata={'steps': steps, 'state': 'Sta7',
                      'reference': 'PS3.8 Table 9-10',
                      'bug_class': 'post-release-processing'},
        )

    @classmethod
    def release_collision(cls) -> AttackResult:
        """Two A-RELEASE-RQs, the collision case of PS3.8 9.3.7.

        Release collision is a real but rarely exercised branch: both sides
        request release at once and the requestor must wait for A-RELEASE-RP
        while the acceptor's own A-RELEASE-RQ is in flight.
        """
        steps = [cls._assoc_pdu(), raw_release_rq(), raw_release_rq()]
        return AttackResult(
            name='sm_release_collision',
            category='state_machine',
            payload=b''.join(steps),
            description='Second A-RELEASE-RQ while the first is unanswered',
            expected_behavior='Target should follow the release-collision rules '
                              'or abort, not double-free the association',
            metadata={'steps': steps, 'state': 'Sta7',
                      'reference': 'PS3.8 9.3.7',
                      'bug_class': 'release-collision'},
        )

    # -------------------------------------------------------------------------
    # Role reversal: acceptor PDUs sent by the requestor
    # -------------------------------------------------------------------------

    @classmethod
    def associate_ac_from_requestor(cls) -> AttackResult:
        """The requestor sends A-ASSOCIATE-AC, which only an acceptor may send.

        An SCP that shares one PDU dispatch table between both roles will
        parse an AC it can never legitimately receive.
        """
        ac_pdu = raw(DICOM() / A_ASSOCIATE_AC(
            called_ae_title='STORESCP', calling_ae_title='C-SCARE-FZ'))
        steps = [ac_pdu]
        return AttackResult(
            name='sm_associate_ac_from_requestor',
            category='state_machine',
            payload=ac_pdu,
            description='A-ASSOCIATE-AC sent by the association requestor in Sta1',
            expected_behavior='An acceptor must reject a PDU only it is allowed '
                              'to send',
            metadata={'steps': steps, 'state': 'Sta1',
                      'reference': 'PS3.8 Table 9-10',
                      'bug_class': 'role-confusion'},
        )

    @classmethod
    def release_rp_from_requestor(cls) -> AttackResult:
        """A-RELEASE-RP sent by the requestor, which only an acceptor may send."""
        rp_pdu = raw(DICOM() / A_RELEASE_RP())
        steps = [cls._assoc_pdu(), rp_pdu]
        return AttackResult(
            name='sm_release_rp_from_requestor',
            category='state_machine',
            payload=b''.join(steps),
            description='A-RELEASE-RP sent by the requestor in Sta6',
            expected_behavior='Target should abort on a response PDU it never '
                              'requested',
            metadata={'steps': steps, 'state': 'Sta6',
                      'reference': 'PS3.8 Table 9-10',
                      'bug_class': 'role-confusion'},
        )

    # -------------------------------------------------------------------------
    # PDV-level framing inside an otherwise valid association
    # -------------------------------------------------------------------------

    @classmethod
    def data_pdv_before_command_pdv(cls) -> AttackResult:
        """A data-set PDV with no command PDV ahead of it.

        PS3.7 6.3.1: every DIMSE message is a command set optionally followed
        by a data set. A data PDV that arrives first has no command context to
        be interpreted against.
        """
        ds = _injection_base_dataset()
        pdv = PresentationDataValueItem(
            context_id=1, is_last=1, is_command=0,
            data=ds.encode(implicit_vr=True))
        pdata = raw(DICOM() / P_DATA_TF(pdv_items=[pdv]))
        steps = [cls._assoc_pdu(), pdata]
        return AttackResult(
            name='sm_data_pdv_before_command_pdv',
            category='state_machine',
            payload=b''.join(steps),
            description='Data-set PDV arrives with no preceding command-set PDV',
            expected_behavior='Target must require a command set before a data '
                              'set (PS3.7 6.3.1)',
            metadata={'steps': steps, 'reference': 'PS3.7 6.3.1',
                      'bug_class': 'dimse-message-ordering'},
        )

    @classmethod
    def unterminated_command_fragment(cls) -> AttackResult:
        """Command PDVs that never set the last-fragment flag.

        Each fragment says more is coming, so a target that buffers until the
        last flag arrives accumulates without bound on a single association.
        """
        fragments = []
        for _ in range(8):
            pdv = PresentationDataValueItem(
                context_id=1, is_last=0, is_command=1,
                data=raw(C_ECHO_RQ(message_id=1))[:16])
            fragments.append(raw(DICOM() / P_DATA_TF(pdv_items=[pdv])))
        steps = [cls._assoc_pdu()] + fragments
        return AttackResult(
            name='sm_unterminated_command_fragment',
            category='state_machine',
            payload=b''.join(steps),
            description='Eight command PDVs, none marked last, then silence',
            expected_behavior='Target should bound reassembly buffers and time '
                              'out an unterminated DIMSE message',
            metadata={'steps': steps, 'fragment_count': 8,
                      'reference': 'PS3.8 9.3.5',
                      'bug_class': 'unbounded-reassembly'},
        )

    @classmethod
    def interleaved_context_ids(cls) -> AttackResult:
        """One message's fragments interleaved with another context's.

        PS3.8 9.3.5 forbids interleaving PDVs of different presentation
        contexts inside a message. A target keying reassembly on the
        connection rather than the context ID will splice them together.
        """
        first = PresentationDataValueItem(
            context_id=1, is_last=0, is_command=1,
            data=raw(C_ECHO_RQ(message_id=1))[:12])
        other = PresentationDataValueItem(
            context_id=3, is_last=0, is_command=1,
            data=raw(C_ECHO_RQ(message_id=2))[:12])
        tail = PresentationDataValueItem(
            context_id=1, is_last=1, is_command=1,
            data=raw(C_ECHO_RQ(message_id=1))[12:])
        steps = [
            cls._assoc_pdu(),
            raw(DICOM() / P_DATA_TF(pdv_items=[first])),
            raw(DICOM() / P_DATA_TF(pdv_items=[other])),
            raw(DICOM() / P_DATA_TF(pdv_items=[tail])),
        ]
        return AttackResult(
            name='sm_interleaved_context_ids',
            category='state_machine',
            payload=b''.join(steps),
            description='PDVs for presentation context 3 interleave the fragments '
                        'of a message on context 1',
            expected_behavior='Reassembly must be per presentation context; '
                              'interleaving should abort (PS3.8 9.3.5)',
            metadata={'steps': steps, 'reference': 'PS3.8 9.3.5',
                      'bug_class': 'cross-context-reassembly'},
        )

    @classmethod
    def concurrent_association_pool_race(cls, workers: int = 10) -> AttackResult:
        """Parallel associations racing DcmSCPPool worker threads and oflog.

        Targets DCMTK 3.6.6 ``DcmSCPPool`` / ``DcmThreadSCP`` (`MaxConnections=10`
        in ``DicomServer.cpp:69``) and ``dcmtk::log4cplus`` ``OFString::assign``
        concurrent logging races (``multithread-scu-backtrace.txt``).
        """
        steps = [
            cls._assoc_pdu(),
            cls._echo_pdata(),
            raw(DICOM() / A_RELEASE_RQ()),
        ]
        return AttackResult(
            name='sm_concurrent_association_pool_race',
            category='state_machine',
            payload=b''.join(steps),
            description=f'{workers} concurrent associations racing DcmSCPPool '
                        'worker threads and oflog OFString logging',
            expected_behavior='Multi-threaded SCP pool and logger must handle '
                              'simultaneous associations without heap corruption',
            metadata={'steps': steps, 'concurrent_workers': workers,
                      'reference': 'DCMTK DcmSCPPool / oflog concurrency',
                      'bug_class': 'thread-pool-logging-race'},
        )

    @classmethod
    def all(cls) -> Generator[AttackResult, None, None]:
        """Yield every state machine attack payload."""
        yield cls.pdata_before_assoc()
        yield cls.release_before_assoc()
        yield cls.double_association()
        yield cls.release_then_pdata()
        yield cls.incomplete_fragment()
        yield cls.abort_then_pdata()
        yield cls.pdata_after_release_rp()
        yield cls.release_collision()
        yield cls.associate_ac_from_requestor()
        yield cls.release_rp_from_requestor()
        yield cls.data_pdv_before_command_pdv()
        yield cls.unterminated_command_fragment()
        yield cls.interleaved_context_ids()
        yield cls.concurrent_association_pool_race()
