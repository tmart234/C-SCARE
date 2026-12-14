# SPDX-License-Identifier: GPL-2.0-only
"""Socket-free CLI regressions for workflow verdicts."""

import json

import pytest

from c_scare import client as client_mod
from c_scare import runner
from c_scare import workflows as workflow_mod
from c_scare.scapy_dicom import (
    CT_IMAGE_STORAGE_SOP_CLASS_UID,
    STATUS_PENDING,
    STATUS_SUCCESS,
)


def test_cred_brute_transport_failure_returns_nonzero(monkeypatch, capsys):
    monkeypatch.setattr(workflow_mod, 'cred_brute', lambda *args, **kwargs: [
        workflow_mod.CredResult(
            username='baseline', accepted=False,
            error='connection refused', is_baseline=True),
        workflow_mod.CredResult(
            username='user', accepted=False, error='connection refused'),
    ])

    result = runner._cmd_workflow([
        'cred-brute', '--ae-title', 'SCP', '--creds', 'user:password'])

    output = capsys.readouterr().out
    assert result == 1
    assert 'NO ANSWER' in output
    assert 'VERIFIED' not in output


def _run(monkeypatch, command, *, find=None, move=None, get=None,
         negotiated_roles=None, extra=None):
    class FakeSession:
        def __init__(self, *args, **kwargs):
            self.negotiated_roles = dict(negotiated_roles or {})

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def associate(self, contexts, roles=None):
            return True

        def c_find(self, query, sop_class_uid):
            return [] if find is None else find

        def c_move(self, query, destination, sop_class_uid):
            return move

        def c_get(self, query, sop_class_uid, strict_role=False):
            return get

    monkeypatch.setattr(client_mod, 'DICOMSession', FakeSession)
    argv = ['--ip', '127.0.0.1', '--port', '104', command,
            '--ae-title', 'SCP']
    if command == 'move':
        argv += ['--dest-ae', 'DEST']
    argv += list(extra or [])
    return runner._cmd_workflow(argv)


def test_find_pending_without_terminal_status_fails(monkeypatch, capsys):
    result = _run(
        monkeypatch, 'find', find=[(STATUS_PENDING, object())])

    assert result == 1
    assert 'without a terminal DIMSE status' in capsys.readouterr().out


def test_move_without_terminal_status_fails(monkeypatch, capsys):
    result = _run(monkeypatch, 'move', move={
        'status': None, 'completed': None, 'failed': None, 'responses': []})

    output = capsys.readouterr().out
    assert result == 1
    assert 'no terminal DIMSE status' in output
    assert '0x0000' not in output


def test_get_without_terminal_status_fails(monkeypatch, capsys):
    result = _run(monkeypatch, 'get', get={
        'status': None, 'num_objects': 0, 'aborted': False,
        'negotiated_roles': {}})

    output = capsys.readouterr().out
    assert result == 1
    assert 'no terminal DIMSE status' in output
    assert '0x0000' not in output


def test_default_get_proposes_storage_context_and_role(monkeypatch):
    from unittest.mock import MagicMock
    session = MagicMock()
    session.__enter__.return_value = session
    session.c_get.return_value = {'status': 0, 'num_objects': 0, 'aborted': False}
    monkeypatch.setattr(client_mod, 'DICOMSession', lambda *args, **kwargs: session)
    assert runner._cmd_workflow([
        'get', '--ae-title', 'SCP', '--storage-sop', CT_IMAGE_STORAGE_SOP_CLASS_UID]) == 0
    assert CT_IMAGE_STORAGE_SOP_CLASS_UID in session.associate.call_args.args[0]
    assert session.associate.call_args.kwargs['roles'][CT_IMAGE_STORAGE_SOP_CLASS_UID] == (0, 1)


def test_successful_move_returns_success(monkeypatch, capsys):
    result = _run(monkeypatch, 'move', move={
        'status': STATUS_SUCCESS, 'completed': 1, 'failed': 0,
        'responses': []})

    assert result == 0
    assert 'status=0x0000' in capsys.readouterr().out


def test_authz_finding_requires_policy_and_disclosure(
        monkeypatch, tmp_path, capsys):
    sarif_path = tmp_path / 'authz.sarif'
    roles = {CT_IMAGE_STORAGE_SOP_CLASS_UID: (0, 1)}
    result = _run(
        monkeypatch, 'get', negotiated_roles=roles,
        get={
            'status': STATUS_SUCCESS,
            'num_objects': 1,
            'aborted': False,
            'negotiated_roles': roles,
        },
        extra=[
            '--strict', '--expect-auth-required',
            '--storage-sop', CT_IMAGE_STORAGE_SOP_CLASS_UID,
            '--sarif', str(sarif_path),
        ])

    sarif = json.loads(sarif_path.read_text())
    finding = sarif['runs'][0]['results'][0]
    assert result == 0
    assert finding['ruleId'].startswith('authz_bypass/')
    assert finding['properties']['auth_required'] is True
    assert finding['properties']['retrieved_objects'] == 1
    assert 'authz bypass' in capsys.readouterr().out


def test_auth_policy_flag_requires_strict_mode():
    with pytest.raises(SystemExit) as exc:
        runner._cmd_workflow([
            'get', '--ae-title', 'SCP', '--expect-auth-required'])

    assert exc.value.code == 2