# SPDX-License-Identifier: GPL-2.0-only
"""Compatibility and invariants for explicit framework result verdicts."""

import pytest

from c_scare.attacks import AttackResult, AttackVerdict


def test_catalog_errors_are_collected_and_fail_execution(monkeypatch):
    from types import SimpleNamespace
    from c_scare import runner
    case = _result()
    args = SimpleNamespace(verbose=False, output=None, result_collector=[])
    monkeypatch.setattr(runner, '_maybe_deliver', lambda *args: (_ for _ in ()).throw(ValueError('failure')))
    assert runner._run_catalog(args, SimpleNamespace(all=lambda: iter([case])), 'test') == 1
    assert args.result_collector == [case]
    assert case.verdict is AttackVerdict.TOOL_ERROR


def test_cve_budget_stop_retains_completed_results(monkeypatch, tmp_path):
    import json
    from c_scare import runner, transport
    cases = [AttackResult(str(index), 'parser', b'x', 'test', 'test') for index in range(2)]
    monkeypatch.setattr(runner.CVEAttacks, 'all', lambda: iter(cases))
    monkeypatch.setattr(runner.deliver, 'send_cstore_outcome',
                        lambda *args, **kwargs: transport.StoreOutcome.from_dimse(0))
    report = tmp_path / 'results.sarif'
    assert runner.main(['--category', 'cve', '--max-associations', '1', '--sarif', str(report)]) == 0
    run = json.loads(report.read_text())['runs'][0]
    assert len(run['results']) == 1
    assert run['properties']['partialRun'] is True
    assert run['invocations'][0]['executionSuccessful'] is True


def test_retrieval_budget_retains_completed_store(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from c_scare import runner, transport
    from c_scare.monitor import ProtocolMonitor, PipelineMonitor
    channel = Mock(carries_whole_file=False)
    channel.name = 'dimse'
    channel.store.return_value = transport.StoreOutcome.from_dimse(0)
    args = SimpleNamespace(_transport=channel, max_associations=1,
                           _monitors=[ProtocolMonitor(), PipelineMonitor()])
    case = AttackResult('test', 'parser', b'x', 'test', 'test')
    runner._run_monitored_test(args, case, ('127.0.0.1', 1), 1)
    assert case.metadata['store_accepted'] is True
    assert case.metadata['retrieve_reason'] == 'association_budget'
    assert case.verdict is AttackVerdict.INCONCLUSIVE
    channel.retrieve.assert_not_called()


def test_smoke_failure_sarif_marks_failed_invocation(monkeypatch, tmp_path):
    import json
    from c_scare import runner
    report = tmp_path / 'smoke.sarif'
    monkeypatch.setattr(runner, '_run_cstore_smoke', lambda *args: 1)
    assert runner.main(['--cstore-smoke', '--sarif', str(report)]) == 1
    run = json.loads(report.read_text())['runs'][0]
    assert run['results'] == []
    assert run['invocations'][0]['executionSuccessful'] is False
    assert run['invocations'][0]['toolExecutionNotifications'][0]['level'] == 'error'


@pytest.mark.parametrize('budget,expected', [(None, 3), (1, 1)])
def test_fuzz_packet_cases_are_framed_and_budgeted(monkeypatch, tmp_path, budget, expected):
    import json
    from c_scare import runner
    from c_scare.responders import accept_association
    from c_scare.scapy_dicom import DICOM, P_DATA_TF, A_ABORT
    deliveries = []

    def send(target, steps, **kwargs):
        deliveries.append(steps)
        return [accept_association(steps[0]), bytes(DICOM() / A_ABORT())]

    monkeypatch.setattr(runner.deliver, 'send_sequence', send)
    report = tmp_path / 'fuzz.sarif'
    arguments = ['--category', 'fuzz_packet', '--live-fuzz-count', '1', '--sarif', str(report)]
    if budget is not None:
        arguments += ['--max-associations', str(budget)]
    assert runner.main(arguments) == 0
    assert len(deliveries) == expected
    assert len(json.loads(report.read_text())['runs'][0]['results']) == expected
    for steps in deliveries:
        assert steps[0][0] == 1
        assert DICOM(steps[1]).haslayer(P_DATA_TF)
    if budget is None:
        store_pdvs = DICOM(deliveries[1][1])[P_DATA_TF].pdv_items
        assert [item.is_command for item in store_pdvs] == [1, 0]


def test_smoke_failure_stops_managed_process(monkeypatch):
    from unittest.mock import Mock
    from c_scare import runner
    process = Mock()
    process.is_alive.return_value = True
    monkeypatch.setattr(runner, 'InstrumentedProcess', lambda *args: process)
    monkeypatch.setattr(runner.time, 'sleep', lambda *args: None)
    monkeypatch.setattr(runner, '_run_cstore_smoke', lambda *args: 1)
    assert runner.main(['--asan-binary', 'fake', '--cstore-smoke', '--category', 'parser']) == 1
    process.stop.assert_called_once()


@pytest.mark.parametrize('failure,exit_code', [(OSError('cannot start'), 1), (KeyboardInterrupt(), 130)])
def test_startup_failure_or_interrupt_stops_managed_process(monkeypatch, failure, exit_code):
    from unittest.mock import Mock
    from c_scare import runner
    process = Mock()
    process.start.side_effect = failure
    monkeypatch.setattr(runner, 'InstrumentedProcess', lambda *args: process)
    assert runner.main(['--asan-binary', 'fake', '--category', 'parser']) == exit_code
    process.stop.assert_called_once()


def test_failed_process_launch_removes_stderr_capture(tmp_path):
    from c_scare.process_manager import InstrumentedProcess
    process = InstrumentedProcess([str(tmp_path / 'does-not-exist')])
    with pytest.raises(OSError):
        process.start()
    assert process._stderr_path is None
    assert process._stderr_file is None


def _result(**kwargs):
    return AttackResult(
        name='case', category='test', payload=b'', description='case',
        expected_behavior='remain healthy', **kwargs)


def test_sarif_retains_execution_semantics_and_error_evidence(tmp_path):
    import json
    from c_scare.results import write_sarif
    from c_scare.monitor import MonitorReport
    report = tmp_path / 'results.sarif'
    cases = [_result(verdict=verdict) for verdict in AttackVerdict]
    cases[-1].monitor_reports = [MonitorReport(False, 'triage:replay_error', 'missing binary')]
    write_sarif(cases, str(report))
    run = json.loads(report.read_text())['runs'][0]
    assert [result['kind'] for result in run['results']] == ['fail', 'pass', 'review', 'review']
    assert [result['level'] for result in run['results']] == ['error', 'none', 'none', 'none']
    assert not run['invocations'][0]['executionSuccessful']
    assert run['results'][-1]['properties']['monitors'][0]['description'] == 'missing binary'


@pytest.mark.parametrize('success,verdict', [
    (True, AttackVerdict.FINDING),
    (False, AttackVerdict.TOOL_ERROR),
    (None, AttackVerdict.INCONCLUSIVE),
])
def test_legacy_constructor_maps_to_explicit_verdict(success, verdict):
    result = _result(success=success)

    assert result.verdict is verdict
    assert result.success is success


@pytest.mark.parametrize('verdict,success', [
    (AttackVerdict.FINDING, True),
    (AttackVerdict.CLEAN, None),
    (AttackVerdict.INCONCLUSIVE, None),
    (AttackVerdict.TOOL_ERROR, False),
])
def test_explicit_verdict_has_compatible_success_view(verdict, success):
    result = _result(verdict=verdict)

    assert result.success is success


def test_assigning_legacy_success_updates_verdict():
    result = _result(verdict=AttackVerdict.CLEAN)

    result.success = True

    assert result.verdict is AttackVerdict.FINDING


def test_constructor_rejects_conflicting_outcomes():
    with pytest.raises(ValueError, match='conflicting verdict'):
        _result(success=True, verdict=AttackVerdict.CLEAN)


def test_old_positional_constructor_order_still_works():
    metadata = {'source': 'legacy'}
    reports = [object()]

    result = AttackResult(
        'case', 'test', b'x', 'description', 'expected',
        metadata, b'response', True, reports)

    assert result.metadata is metadata
    assert result.response == b'response'
    assert result.monitor_reports is reports
    assert result.verdict is AttackVerdict.FINDING


def test_assigning_verdict_string_is_normalized():
    result = _result()

    result.verdict = 'clean'

    assert result.verdict is AttackVerdict.CLEAN