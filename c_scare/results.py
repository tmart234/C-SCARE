# SPDX-License-Identifier: GPL-2.0-only
"""Shared execution results plus console and SARIF rendering."""

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any, Dict, List, Optional, Union

__all__ = [
    'AttackVerdict', 'AttackResult',
    'print_banner', 'print_result', 'write_sarif',
]


class AttackVerdict(str, Enum):
    """Unambiguous outcome of executing or inspecting an attack case."""

    FINDING = 'finding'
    CLEAN = 'clean'
    INCONCLUSIVE = 'inconclusive'
    TOOL_ERROR = 'tool_error'

    @classmethod
    def from_success(cls, success: Optional[bool]) -> 'AttackVerdict':
        """Map the legacy nullable boolean to its closest explicit verdict."""
        if success is True:
            return cls.FINDING
        if success is False:
            return cls.TOOL_ERROR
        return cls.INCONCLUSIVE

    @property
    def success(self) -> Optional[bool]:
        """Legacy nullable-boolean view used by pre-verdict callers."""
        if self is AttackVerdict.FINDING:
            return True
        if self is AttackVerdict.TOOL_ERROR:
            return False
        return None


@dataclass(init=False)
class AttackResult:
    """Result of an attack test with an explicit execution verdict.

    ``success`` remains a read/write compatibility view: ``True`` maps to a
    finding, ``False`` to a tool error, and ``None`` to inconclusive. New code
    should use :attr:`verdict`, which distinguishes clean from inconclusive.
    """

    name: str
    category: str
    payload: bytes
    description: str
    expected_behavior: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    response: Optional[bytes] = None
    sent_payload: Optional[bytes] = None
    monitor_reports: List[Any] = field(default_factory=list)
    verdict: AttackVerdict = AttackVerdict.INCONCLUSIVE

    def __init__(self, name: str, category: str, payload: bytes,
                 description: str, expected_behavior: str,
                 metadata: Optional[Dict[str, Any]] = None,
                 response: Optional[bytes] = None,
                 success: Optional[bool] = None,
                 monitor_reports: Optional[List[Any]] = None, *,
                 verdict: Optional[Union[AttackVerdict, str]] = None):
        self.name = name
        self.category = category
        self.payload = payload
        self.description = description
        self.expected_behavior = expected_behavior
        self.metadata = {} if metadata is None else metadata
        self.response = response
        self.sent_payload = None
        self.monitor_reports = [] if monitor_reports is None else monitor_reports
        explicit = AttackVerdict(verdict) if verdict is not None else None
        legacy = AttackVerdict.from_success(success)
        if explicit is not None and success is not None and explicit is not legacy:
            raise ValueError(
                f'conflicting verdict={explicit.value!r} and success={success!r}')
        self.verdict = explicit or legacy

    @property
    def success(self) -> Optional[bool]:
        """Backward-compatible nullable-boolean view of :attr:`verdict`."""
        return self.verdict.success

    @success.setter
    def success(self, value: Optional[bool]) -> None:
        self.verdict = AttackVerdict.from_success(value)

    def __setattr__(self, name: str, value: Any) -> None:
        if name == 'verdict' and not isinstance(value, AttackVerdict):
            value = AttackVerdict(value)
        object.__setattr__(self, name, value)

    @property
    def cve(self) -> Optional[str]:
        """Get CVE reference if present."""
        return self.metadata.get('cve')


_SARIF_ERROR_FINDING_PREFIXES = (
    'asan:', 'ubsan:', 'msan:', 'lsan:', 'crash:',
    'protocol:accepted', 'resource:', 'canary:', 'coredump:',
    'filesystem-canary', 'target-coredump',
)
_SARIF_WARNING_FINDING_PREFIXES = ('network:', 'protocol:unexpected_pdu')


def _sarif_fingerprint(result, detections) -> str:
    parts = [f'{report.finding_type}' for report in detections]
    for report in detections:
        if report.evidence:
            parts.append(report.evidence.strip().splitlines()[0].strip())
            break
    if not parts:
        parts = [result.category, result.name]
    return hashlib.sha256('\n'.join(parts).encode()).hexdigest()[:16]


def _sarif_level(result, detections) -> str:
    if result.verdict is not AttackVerdict.FINDING:
        return 'none'
    finding_types = [report.finding_type or '' for report in detections]
    if any(kind.startswith(_SARIF_ERROR_FINDING_PREFIXES)
           for kind in finding_types):
        return 'error'
    if any(kind.startswith(_SARIF_WARNING_FINDING_PREFIXES)
           for kind in finding_types):
        return 'warning'
    if detections:
        return 'warning'
    if result.verdict in (AttackVerdict.FINDING, AttackVerdict.TOOL_ERROR):
        return 'error'
    return 'note'


def write_sarif(results: list, filepath: str, *,
                execution_successful: Optional[bool] = None,
                run_reason: Optional[str] = None) -> None:
    """Write execution results as SARIF v2.1.0."""
    rules = {}
    sarif_results = []
    metadata_keys = (
        'delivery', 'mutation', 'started_at', 'ended_at',
        'started_epoch_ns', 'ended_epoch_ns', 'duration_ms',
        'transport', 'cstore_status', 'store_accepted',
        'delivery_error', 'cstore_file', 'cstore_file_mutation',
        'cstore_file_volume_slices', 'cstore_file_attack_slice',
        'cstore_file_display_volume_slices', 'cstore_file_attack_item',
        'cstore_file_attack_series', 'cstore_file_attack_status',
        'cstore_file_attack_reason', 'cstore_file_source_slices',
        'cstore_file_min_volume_slices', 'cstore_file_volume_window',
        'cstore_file_volume_accepted_slices', 'cstore_file_volume_statuses',
        'cstore_file_base_sop_instance_uid',
        'cstore_file_base_study_instance_uid',
        'cstore_file_base_series_instance_uid',
        'cstore_file_base_patient_id', 'requested_scp_role',
        'granted_scp_role', 'authenticated', 'auth_required',
        'retrieved_objects', 'terminal_status', 'negotiated_roles',
        'sent_sha256', 'delivered_identity', 'sequence_evidence',
        'execution_error', 'retrieve_reason', 'replay_commands',
    )

    for result in results:
        rule_id = f'{result.category}/{result.name}'
        if rule_id not in rules:
            rule = {
                'id': rule_id,
                'shortDescription': {'text': result.name},
            }
            if result.cve:
                rule['helpUri'] = (
                    'https://cve.mitre.org/cgi-bin/cvename.cgi?name='
                    f'{result.cve}')
            rules[rule_id] = rule

        detections = [report for report in result.monitor_reports
                      if report.detected]
        rendered = {
            'ruleId': rule_id,
            'kind': {
                AttackVerdict.FINDING: 'fail',
                AttackVerdict.CLEAN: 'pass',
                AttackVerdict.INCONCLUSIVE: 'review',
                AttackVerdict.TOOL_ERROR: 'review',
            }[result.verdict],
            'level': _sarif_level(result, detections),
            'message': {'text': result.description},
            'partialFingerprints': {
                'cscareFinding/v1': _sarif_fingerprint(result, detections),
            },
            'properties': {
                'category': result.category,
                'expected_behavior': result.expected_behavior,
                'verdict': result.verdict.value,
            },
        }
        crash_path = result.metadata.get('crash_path')
        if crash_path:
            rendered['locations'] = [{
                'physicalLocation': {
                    'artifactLocation': {'uri': crash_path},
                },
            }]
        if result.cve:
            rendered['properties']['cve'] = result.cve
        for key in metadata_keys:
            if result.metadata.get(key) is not None:
                rendered['properties'][key] = result.metadata[key]
        if result.monitor_reports:
            rendered['properties']['monitors'] = [
                {
                    'detected': report.detected,
                    'finding_type': report.finding_type,
                    'description': report.description,
                    'evidence': report.evidence,
                }
                for report in result.monitor_reports
            ]
        sarif_results.append(rendered)

    sarif = {
        '$schema': ('https://raw.githubusercontent.com/oasis-tcs/'
                    'sarif-spec/main/sarif-2.1/schema/'
                    'sarif-schema-2.1.0.json'),
        'version': '2.1.0',
        'runs': [{
            'tool': {
                'driver': {
                    'name': 'C-SCARE',
                    'informationUri': 'https://github.com/tmart234/C-SCARE',
                    'rules': list(rules.values()),
                },
            },
            'results': sarif_results,
            'invocations': [{
                'executionSuccessful': not any(
                    result.verdict is AttackVerdict.TOOL_ERROR for result in results),
                'toolExecutionNotifications': [
                    {'level': 'error', 'message': {'text': (
                        result.metadata.get('execution_error')
                        or '\n'.join(report.description for report in result.monitor_reports)
                        or result.description)}}
                    for result in results if result.verdict is AttackVerdict.TOOL_ERROR
                ],
            }],
        }],
    }
    invocation = sarif['runs'][0]['invocations'][0]
    if execution_successful is False:
        invocation['executionSuccessful'] = False
    if run_reason or (execution_successful is False
                      and not invocation['toolExecutionNotifications']):
        invocation['toolExecutionNotifications'].append({
            'level': 'warning' if invocation['executionSuccessful'] else 'error',
            'message': {'text': run_reason or 'Execution did not complete successfully'},
        })
        sarif['runs'][0]['properties'] = {
            'partialRun': True,
            'terminationReason': run_reason or 'execution_failed',
        }
    with open(filepath, 'w', encoding='utf-8') as handle:
        json.dump(sarif, handle, indent=2)


def print_banner() -> None:
    print(r"""
  ____     ____
 / ___|   / ___|  ___ __ _ _ __ ___
| |   ____\___ \ / __/ _` | '__/ _ \
| |__|_____|__) | (_| (_| | | |  __/
 \____|   |____/ \___\__,_|_|  \___|

    DICOM Security Testing Framework
""")


def print_result(result: AttackResult, verbose: bool = False) -> None:
    """Print one result in a compact or verbose form."""
    status = {
        AttackVerdict.FINDING: 'FINDING',
        AttackVerdict.TOOL_ERROR: 'ERROR',
        AttackVerdict.CLEAN: 'NO FINDING',
        AttackVerdict.INCONCLUSIVE: 'INCONCLUSIVE',
    }[result.verdict]
    cve_tag = f' [{result.cve}]' if result.cve else ''
    detections = [report for report in result.monitor_reports
                  if report.detected]
    detection = f' -> {detections[0].finding_type}' if detections else ''
    print(f'{status} {result.name}{cve_tag}{detection}')
    if not verbose:
        return
    print(f'  Category: {result.category}')
    print(f'  Description: {result.description}')
    print(f'  Expected: {result.expected_behavior}')
    if result.metadata:
        print(f'  Metadata: {result.metadata}')
    print(f'  Payload size: {len(result.payload)} bytes')
    if result.response:
        print(f'  Response size: {len(result.response)} bytes')
    for report in detections:
        print(f'  Monitor: {report.finding_type} - {report.description}')
        if report.evidence:
            for line in report.evidence.split('\n')[:5]:
                print(f'    {line}')
    print()