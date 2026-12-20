# SPDX-License-Identifier: GPL-2.0-only
"""Coverage tests for deterministic pure logic: seeds, process manager,
__main__ entry point, profile validation, and ParserAttacks.generate_corpus."""
import copy
import os
import runpy
import subprocess
import sys

import pytest

from c_scare.attacks import (
    AttackVerdict,
    CombinedAttacks,
    ParserAttacks,
    ProtocolSeedGenerator,
    TargetedSeedGenerator,
)
from c_scare import profiles


# ---------------------------------------------------------------- seeds ----

def _pydicom_ds():
    from pydicom.dataset import Dataset
    ds = Dataset()
    ds.SOPClassUID = '1.2.3'
    ds.PatientName = 'Test^Patient'
    ds.Rows = 10
    ds.PixelData = b'\x00\x01\x02\x03'
    return ds


def test_fuzz_association_yields_named_payloads():
    results = list(ProtocolSeedGenerator.fuzz_association(count=3))
    assert [r.name for r in results] == ['fuzz_assoc_0', 'fuzz_assoc_1', 'fuzz_assoc_2']
    assert all(r.category == 'fuzzer' for r in results)
    assert all(r.payload for r in results)  # scapy fuzz path, not TOOL_ERROR
    assert all(r.metadata['mutation'] == 'scapy_fuzz' for r in results)


def test_protocol_seed_all_combines_both_generators():
    results = list(ProtocolSeedGenerator.all(count=2))
    assert len(results) == 4
    assert [r.name for r in results[:2]] == ['fuzz_assoc_0', 'fuzz_assoc_1']
    assert results[2].name == 'fuzz_cstore_0'
    assert results[3].name == 'fuzz_cstore_1'


def test_target_vr_parser_only_matches_requested_vr():
    gen = TargetedSeedGenerator(_pydicom_ds())
    results = list(gen.target_vr_parser('PN'))
    assert len(results) == 5  # one per invalid VR
    assert all(r.metadata['original_vr'] == 'PN' for r in results)
    assert {r.metadata['fuzzed_vr'] for r in results} == {'XX', '\x00\x00', 'ZZ', '!!', '  '}
    assert list(gen.target_vr_parser('ZZ')) == []


def test_target_length_handling_covers_each_tag_and_length():
    gen = TargetedSeedGenerator(_pydicom_ds())
    results = list(gen.target_length_handling())
    assert len(results) == 4 * 4  # 4 tags x 4 lengths
    assert {r.metadata['fuzzed_length'] for r in results} == {0, 1, 0xFFFF, 0xFFFFFFFF}
    assert all(r.payload for r in results)


def test_target_pixel_data_present_and_absent():
    gen = TargetedSeedGenerator(_pydicom_ds())
    results = list(gen.target_pixel_data())
    assert [r.metadata['rows'] for r in results] == [0, 1, 0xFFFF]
    assert all(r.payload for r in results)

    from pydicom.dataset import Dataset
    gen2 = TargetedSeedGenerator(Dataset())  # no (7FE0,0010)
    assert list(gen2.target_pixel_data()) == []


def test_combined_bitflip_corruption_changes_bytes_and_caps_flips():
    import random
    random.seed(42)
    result = CombinedAttacks.bitflip_corruption(b'\x00' * 16, flip_count=10)
    assert result.payload != b'\x00' * 16
    assert len(result.payload) == 16
    assert result.metadata['inner_attack'] == 'bitflip'
    # flip_count larger than payload: min() caps, no IndexError
    assert len(CombinedAttacks.bitflip_corruption(b'ab', flip_count=99).payload) == 2
    # empty input: no flips possible
    assert CombinedAttacks.bitflip_corruption(b'').payload == b''


def test_combined_all_yields_zero_length():
    results = list(CombinedAttacks.all())
    assert len(results) == 1
    assert results[0].metadata['bug_class'] == 'empty-dataset'
    assert results[0].payload == b''


# ------------------------------------------------------- process manager ----

def test_process_manager_unstarted_state():
    from c_scare.process_manager import InstrumentedProcess
    p = InstrumentedProcess([sys.executable, '-c', 'pass'])
    assert p.is_alive() is False
    assert p.exit_code() is None
    assert p.drain_log() == ''
    assert p.get_full_log() == ''
    assert p.stop() == 0  # unstarted stop is a no-op returning 0


def test_process_manager_lifecycle_and_log_drain():
    from c_scare.process_manager import InstrumentedProcess
    import time
    code = "import sys, time; print('first', file=sys.stderr); time.sleep(0.2)"
    with InstrumentedProcess([sys.executable, '-c', code]) as p:
        assert p.is_alive()
        for _ in range(50):
            if not p.is_alive():
                break
            time.sleep(0.05)
    assert p.exit_code() == 0
    assert p.get_full_log() == ''  # stop() cleaned up the temp file
    assert p.drain_log() == ''


def test_process_manager_drain_log_incremental():
    from c_scare.process_manager import InstrumentedProcess
    import time
    code = ("import sys, time; print('one', file=sys.stderr, flush=True); "
            "time.sleep(0.3); print('two', file=sys.stderr, flush=True)")
    p = InstrumentedProcess([sys.executable, '-c', code])
    p.start()
    try:
        first = ''
        for _ in range(50):
            first = p.drain_log()
            if 'one' in first:
                break
            time.sleep(0.05)
        assert 'one' in first
        # Wait for completion, then drain the remainder only.
        for _ in range(50):
            if not p.is_alive():
                break
            time.sleep(0.05)
        rest = p.drain_log()
        assert 'two' in rest and 'one' not in rest
        assert 'one' in p.get_full_log() and 'two' in p.get_full_log()
    finally:
        p.stop()


def test_process_manager_restart():
    from c_scare.process_manager import InstrumentedProcess
    import time
    p = InstrumentedProcess([sys.executable, '-c', 'import time; time.sleep(30)'])
    p.start()
    assert p.is_alive()
    p.restart()
    assert p.is_alive()
    assert p.stop() in (-15, -9, 0) or p.exit_code() is not None
    assert p.is_alive() is False


def test_process_manager_stop_running_process():
    from c_scare.process_manager import InstrumentedProcess
    p = InstrumentedProcess([sys.executable, '-c', 'import time; time.sleep(30)'])
    p.start()
    assert p.exit_code() is None
    code = p.stop()
    assert code is not None
    assert p.is_alive() is False
    assert p.stop() == code or p.stop() == 0  # second stop is safe


# --------------------------------------------------------------- __main__ ----

def test_main_module_delegates_to_runner_main(monkeypatch):
    import c_scare.runner
    monkeypatch.setattr(c_scare.runner, 'main', lambda *a, **k: 42)
    with pytest.raises(SystemExit) as exc:
        runpy.run_module('c_scare', run_name='__main__')
    assert exc.value.code == 42


def test_python_m_c_scare_help_exits_zero():
    result = subprocess.run(
        [sys.executable, '-m', 'c_scare', '--help'],
        capture_output=True, text=True, timeout=30)
    assert result.returncode == 0
    assert 'usage' in result.stdout.lower() or 'c-scare' in result.stdout.lower() or result.stdout


# ------------------------------------------------------------- profiles ----

def _file_raw():
    return {
        'schema': 1, 'name': 't', 'engine': 'aflpp', 'kind': 'file',
        'harness': 'fuzz_file.sh', 'binary': 'bin', 'build_subdir': 'build',
        'argv': ['bin', '@@'],
    }


def _net_raw():
    raw = {
        'schema': 1, 'name': 't', 'engine': 'aflnet', 'kind': 'net-scp',
        'harness': 'fuzz_net.sh', 'binary': 'bin', 'build_subdir': 'build',
        'port': 11112,
        'input': {'mode': 'network'},
        'association': {'calling_ae': 'FUZZER', 'called_ae': 'TARGET'},
        'flows': [{'name': 'echo', 'dimse': 'C_ECHO_RQ',
                   'abstract_syntax': 'VERIFICATION_SOP_CLASS_UID',
                   'transfer_syntaxes': ['DEFAULT_TRANSFER_SYNTAX_UID']}],
        'argv': ['{{PORT}}'],
        'triage': {'mode': 'net-replay', 'server_argv': ['{{PORT}}']},
    }
    return raw


def _validate(raw, repo='/repo'):
    profiles._validate_profile('t', raw, repo)


@pytest.mark.parametrize('mutate,message', [
    (lambda r: r.pop('binary'), 'missing required'),
    (lambda r: r.update(schema=2), 'unsupported schema'),
    (lambda r: r.update(kind='bogus'), 'invalid kind'),
    (lambda r: r.update(harness='sub/fuzz_file.sh'), 'harness must be'),
    (lambda r: r.update(harness='fuzz_file.txt'), 'harness must be'),
    (lambda r: r.update(input={'mode': 'bogus'}), 'invalid input mode'),
    (lambda r: r.update(input={'mode': 'network'}, triage={'mode': 'net-replay'}), 'requires input/triage'),
    (lambda r: r.update(argv=[]), 'argv must be'),
    (lambda r: r.update(argv='bin'), 'argv must be'),
    (lambda r: r.update(argv=['{{BOGUS}}']), 'unknown token'),
    (lambda r: r.update(readiness={'port_wait_s': 0}), 'port_wait_s must be positive'),
    (lambda r: r.update(port=11112), 'must not set port'),
])
def test_validate_file_profile_rejects(mutate, message):
    raw = _file_raw()
    mutate(raw)
    with pytest.raises(ValueError, match=message):
        _validate(raw)


def test_validate_file_profile_accepts_valid():
    _validate(_file_raw())  # defaults: file/file-arg


@pytest.mark.parametrize('mutate,message', [
    (lambda r: r.update(port=None), 'port must be in'),
    (lambda r: r.update(port=True), 'port must be in'),
    (lambda r: r['association'].update(calling_ae=''), 'calling_ae'),
    (lambda r: r['association'].update(calling_ae='éé'), 'calling_ae'),
    (lambda r: r['association'].update(max_pdu_length=0x100000000), 'max_pdu_length'),
    (lambda r: r.update(flows='echo'), 'requires flows'),
    (lambda r: r.update(flows=['echo']), 'flow 0 must be a mapping'),
    (lambda r: r.update(flows=[{'name': 'echo'}]), 'missing'),
    (lambda r: r.update(flows=[{'name': 'echo', 'dimse': 'C_ECHO_RQ',
                                'abstract_syntax': 'VERIFICATION_SOP_CLASS_UID',
                                'transfer_syntaxes': ['DEFAULT_TRANSFER_SYNTAX_UID']},
                               {'name': 'echo', 'dimse': 'C_ECHO_RQ',
                                'abstract_syntax': 'VERIFICATION_SOP_CLASS_UID',
                                'transfer_syntaxes': ['DEFAULT_TRANSFER_SYNTAX_UID']}]),
     'duplicate flow name'),
    (lambda r: r.update(flows=[{'name': 'echo', 'dimse': 'C_ECHO_RQ',
                                'abstract_syntax': 'VERIFICATION_SOP_CLASS_UID'}]),
     'requires transfer_syntaxes'),
    (lambda r: r['triage'].update(server_argv=[]), 'server_argv must be'),
    (lambda r: r['triage'].update(support_files='x'), 'support_files must be a list'),
    (lambda r: r['triage'].update(support_files=[{'template': 't'}]), 'requires template'),
    (lambda r: r['triage'].update(support_files=[{'template': 't', 'output': 'sub/o'}]),
     'requires template'),
])
def test_validate_net_profile_rejects(mutate, message):
    raw = _net_raw()
    mutate(raw)
    with pytest.raises(ValueError, match=message):
        _validate(raw)


def test_validate_net_profile_accepts_valid():
    _validate(_net_raw())


def test_validate_net_server_argv_without_port_needs_config_template(tmp_path):
    raw = _net_raw()
    raw['triage']['server_argv'] = ['--listen']  # no {{PORT}}
    with pytest.raises(ValueError, match='dynamic port requires'):
        _validate(raw, repo=str(tmp_path))

    # Template present but lacking {{PORT}} also fails.
    tpl = tmp_path / 'cfg.template'
    tpl.write_text('port 11112\n')
    raw['config'] = {'template': str(tpl)}
    with pytest.raises(ValueError, match='config.template must contain'):
        _validate(raw, repo=str(tmp_path))

    tpl.write_text('port {{PORT}}\n')
    _validate(raw, repo=str(tmp_path))  # passes


def test_resolve_uid_none_passthrough():
    assert profiles.resolve_cscare_uid(None) is None
    assert profiles.resolve_pydicom_uid(None) is None


def test_load_profile_root_must_be_mapping(tmp_path):
    targets = tmp_path / 'fuzz' / 'targets'
    targets.mkdir(parents=True)
    (targets / 'bogus.yaml').write_text('- just\n- a\n- list\n')
    with pytest.raises(ValueError, match='root must be a mapping'):
        profiles.load_profile('bogus', repo=str(tmp_path))


# ------------------------------------------------------- generate_corpus ----

def test_generate_corpus_caps_at_catalog_and_writes_files(tmp_path):
    results = ParserAttacks.generate_corpus(str(tmp_path), count=100)
    assert len(results) == 12
    # Attack names repeat (two invalid_vr / sequence_bomb variants); filepaths don't.
    assert len({r.metadata['filepath'] for r in results}) == 12
    for r in results:
        assert os.path.dirname(r.metadata['filepath']) == str(tmp_path)
        assert r.metadata['filepath'].endswith('.dcm')
        data = open(r.metadata['filepath'], 'rb').read()
        assert data[128:132] == b'DICM'  # Part 10 file
        assert data  # non-empty


def test_generate_corpus_respects_count(tmp_path):
    assert len(ParserAttacks.generate_corpus(str(tmp_path), count=3)) == 3
    assert len(ParserAttacks.generate_corpus(str(tmp_path / 'empty'), count=0)) == 0
    # Nested output dir is created.
    assert (tmp_path / 'empty').is_dir()
