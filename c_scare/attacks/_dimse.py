# SPDX-License-Identifier: GPL-2.0-only
from ._common import *

# =============================================================================
# CVE Attacks - CVE-specific reproductions
# =============================================================================

ICSMA_26_181_01 = 'ICSMA-26-181-01'




def _cfind_pdata_bytes(identifier: Dataset,
                       sop_class_uid: str = MODALITY_WORKLIST_FIND_SOP_CLASS_UID,
                       message_id: int = 1,
                       implicit_vr: bool = True) -> bytes:
    identifier_bytes = identifier.encode(implicit_vr=implicit_vr)
    cmd = C_FIND_RQ(
        affected_sop_class_uid=sop_class_uid,
        message_id=message_id,
        priority=0x0000,
    )
    cmd_pdv = PresentationDataValueItem(
        context_id=1,
        is_last=1,
        is_command=1,
        data=raw(cmd),
    )
    data_pdv = PresentationDataValueItem(
        context_id=1,
        is_last=1,
        is_command=0,
        data=identifier_bytes,
    )
    return raw(DICOM() / P_DATA_TF(pdv_items=[cmd_pdv, data_pdv]))


def _cstore_pdata_bytes(dataset: Optional[bytes],
                        sop_class_uid: str = SECONDARY_CAPTURE_SOP_CLASS_UID,
                        sop_instance_uid: str = DEFAULT_SOP_INSTANCE_UID,
                        message_id: int = 1,
                        priority: int = 0x0002,
                        data_set_type: int = 0x0000,
                        move_originator_ae_title: Optional[str] = None,
                        move_originator_message_id: Optional[int] = None) -> bytes:
    kwargs = {
        'affected_sop_class_uid': sop_class_uid,
        'affected_sop_instance_uid': sop_instance_uid,
        'message_id': message_id,
        'priority': priority,
        'data_set_type': data_set_type,
    }
    if move_originator_ae_title is not None:
        kwargs['move_originator_ae_title'] = move_originator_ae_title
    if move_originator_message_id is not None:
        kwargs['move_originator_message_id'] = move_originator_message_id

    cmd = C_STORE_RQ(**kwargs)
    pdv_items = [PresentationDataValueItem(
        context_id=1,
        is_last=1,
        is_command=1,
        data=raw(cmd),
    )]
    if dataset is not None:
        pdv_items.append(PresentationDataValueItem(
            context_id=1,
            is_last=1,
            is_command=0,
            data=dataset,
        ))
    return raw(DICOM() / P_DATA_TF(pdv_items=pdv_items))


def _cstore_sequence_bytes(dataset: Optional[bytes], **kwargs) -> Tuple[bytes, List[bytes]]:
    assoc = raw_associate_rq(
        'STORESCP', 'C-SCARE-FZ',
        kwargs.get('sop_class_uid', SECONDARY_CAPTURE_SOP_CLASS_UID))
    pdata = _cstore_pdata_bytes(dataset, **kwargs)
    release = raw_release_rq()
    steps = [assoc, pdata, release]
    return b''.join(steps), steps


def _icsma_metadata(cve: str,
                    cwe: str,
                    blackbox_driver: str,
                    greybox_driver: str,
                    target: str) -> Dict[str, Any]:
    return {
        'cve': cve,
        'advisory': ICSMA_26_181_01,
        'cwe': cwe,
        'coverage_mode': 'both',
        'blackbox_driver': blackbox_driver,
        'greybox_driver': greybox_driver,
        'target': target,
    }
