# SPDX-License-Identifier: GPL-2.0-only
from ._common import *

# =============================================================================
# DIMSE-N Attacks - normalized services: MPPS, Storage Commitment (PS3.7 10.1)
# =============================================================================

def _n_pdata_bytes(command_pkt, dataset: Optional[bytes] = None,
                   context_id: int = 1) -> bytes:
    """Wrap a DIMSE-N command (and optional data set) in one P-DATA-TF."""
    pdv_items = [PresentationDataValueItem(
        context_id=context_id, is_last=1, is_command=1, data=raw(command_pkt),
    )]
    if dataset is not None:
        pdv_items.append(PresentationDataValueItem(
            context_id=context_id, is_last=1, is_command=0, data=dataset,
        ))
    return raw(DICOM() / P_DATA_TF(pdv_items=pdv_items))


def _n_service_sequence(command_pkt,
                        sop_class_uid: str,
                        dataset: Optional[bytes] = None,
                        called_ae: str = 'MPPSSCP') -> Tuple[bytes, List[bytes]]:
    """A-ASSOCIATE-RQ || DIMSE-N P-DATA-TF || A-RELEASE-RQ."""
    assoc = raw_associate_rq(called_ae, 'C-SCARE-FZ', sop_class_uid)
    pdata = _n_pdata_bytes(command_pkt, dataset)
    release = raw_release_rq()
    steps = [assoc, pdata, release]
    return b''.join(steps), steps


def _dimse_n_metadata(service: str, command: str, **extra) -> Dict[str, Any]:
    metadata = {
        'service_class': service,
        'dimse_command': command,
        'target_role': 'scp-server',
        'delivery': 'dicom-sequence',
        'reference': 'PS3.4 Annex F (MPPS) / Annex J (Storage Commitment)',
    }
    metadata.update(extra)
    return metadata
