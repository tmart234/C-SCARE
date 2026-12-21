# SPDX-License-Identifier: GPL-2.0-only
"""Tests for declarative target profiles and their wiring into the fuzzer.

These lock down (a) that the profiles are the single source of truth for the
grey-box targets, and (b) that a profile's AE titles / SOP classes / transfer
syntaxes actually flow into the A-ASSOCIATE-RQ + P-DATA-TF seed bytes, the
DICOM file-seed baselines, and the rendered dcmqrscp.cfg — not inert metadata.
"""
import importlib.util
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess

import pytest

import c_scare
from c_scare import greybox, profiles

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(REPO_ROOT, 'fuzz', 'harness')

EXPECTED = {
    'file', 'parse', 'net-storescp', 'net-dcmrecv', 'net-dcmqrscp', 'scu',
    'xml2dcm', 'json2dcm', 'dcmgpdir', 'dcmj2pnm',
}

EXPECTED_TARGETS = {
    'file': 'fuzz_file.sh',
    'parse': 'fuzz_file.sh',
    'net-storescp': 'fuzz_net.sh',
    'net-dcmrecv': 'fuzz_dcmrecv.sh',
    'net-dcmqrscp': 'fuzz_dcmqrscp.sh',
    'scu': 'fuzz_scu.sh',
    'xml2dcm': 'fuzz_file.sh',
    'json2dcm': 'fuzz_file.sh',
    'dcmgpdir': 'fuzz_file.sh',
    'dcmj2pnm': 'fuzz_file.sh',
}


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ae(value):
    """Normalise a (possibly bytes, space-padded) AE-title field to str."""
    if isinstance(value, bytes):
        value = value.decode('ascii', 'replace')
    return value.strip()


# --------------------------------------------------------------------------
# Loader + derivation
# --------------------------------------------------------------------------

def test_load_all_profiles():
    profs = profiles.load_profiles()
    assert set(profs) == EXPECTED
    for p in profs.values():
        assert p.engine in ('aflpp', 'aflnet')
        assert p.kind in ('file', 'net-scp', 'scu')
        assert p.harness and p.binary and p.build_subdir


def test_targets_derived_from_profiles():
    assert greybox.TARGETS == EXPECTED_TARGETS
    assert set(greybox.NET_TARGETS) == {
        'net-storescp', 'net-dcmrecv', 'net-dcmqrscp',
    }


def test_profile_name_mismatch_rejected(tmp_path):
    targets = tmp_path / 'fuzz' / 'targets'
    targets.mkdir(parents=True)
    (targets / 'bogus.yaml').write_text(
        'name: not-bogus\nengine: aflpp\nkind: file\nharness: x.sh\n')
    with pytest.raises(ValueError):
        profiles.load_profile('bogus', repo=str(tmp_path))


def test_missing_profile_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        profiles.load_profile('does-not-exist', repo=str(tmp_path))


def _write_test_profile(tmp_path, overrides=None):
    import copy
    import yaml

    raw = {
        'schema': 1,
        'name': 'bogus',
        'engine': 'aflnet',
        'kind': 'net-scp',
        'harness': 'fuzz_net.sh',
        'binary': 'storescp',
        'build_subdir': 'build-net',
        'port': 11112,
        'input': {'mode': 'network'},
        'association': {
            'calling_ae': 'FUZZER',
            'called_ae': 'TARGET',
            'max_pdu_length': 16384,
        },
        'flows': [{
            'name': 'echo',
            'dimse': 'C_ECHO_RQ',
            'abstract_syntax': 'VERIFICATION_SOP_CLASS_UID',
            'transfer_syntaxes': ['DEFAULT_TRANSFER_SYNTAX_UID'],
        }],
        'argv': ['{{PORT}}'],
        'triage': {'mode': 'net-replay', 'server_argv': ['{{PORT}}']},
        'shutdown': {'signal': 'SIGINT'},
    }
    for path, value in (overrides or {}).items():
        target = raw
        parts = path.split('.')
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        if value is None:
            target.pop(parts[-1], None)
        else:
            target[parts[-1]] = copy.deepcopy(value)
    targets = tmp_path / 'fuzz' / 'targets'
    targets.mkdir(parents=True)
    (targets / 'bogus.yaml').write_text(yaml.safe_dump(raw))


@pytest.mark.parametrize('overrides,message', [
    ({'engine': 'honggfuzz'}, 'invalid engine'),
    ({'kind': 'net-scp', 'engine': 'aflpp'}, 'requires engine'),
    ({'input.mode': 'file'}, 'requires input/triage modes'),
    ({'triage.mode': 'unknown'}, 'invalid triage mode'),
    ({'port': 70000}, 'port must be in'),
    ({'association.called_ae': 'A' * 17}, 'called_ae'),
    ({'association.max_pdu_length': -1}, 'max_pdu_length'),
    ({'flows': []}, 'requires flows'),
    ({'flows': [{
        'name': 'echo', 'dimse': 'C_ECHO_RQ',
        'abstract_syntax': 'VERIFICATION_SOP_CLASS_UID',
    }]}, 'requires transfer_syntaxes'),
    ({'triage.server_argv': ['--listen']}, 'dynamic port requires'),
    ({'shutdown.signal': 'SIGBOGUS'}, 'invalid shutdown signal'),
    ({'argv': ['{{UNKNOWN}}']}, 'unknown token'),
])
def test_invalid_profile_schema_rejected(tmp_path, overrides, message):
    _write_test_profile(tmp_path, overrides)

    with pytest.raises(ValueError, match=message):
        profiles.load_profile('bogus', repo=str(tmp_path))


# --------------------------------------------------------------------------
# UID resolution + token substitution
# --------------------------------------------------------------------------

def test_resolve_cscare_uid():
    assert profiles.resolve_cscare_uid('VERIFICATION_SOP_CLASS_UID') == \
        c_scare.VERIFICATION_SOP_CLASS_UID
    # Raw dotted UID passes through verbatim.
    assert profiles.resolve_cscare_uid('1.2.840.10008.1.1') == '1.2.840.10008.1.1'
    with pytest.raises(ValueError):
        profiles.resolve_cscare_uid('NOT_A_REAL_SYMBOL')


def test_resolve_pydicom_uid():
    from pydicom.uid import ExplicitVRLittleEndian
    assert profiles.resolve_pydicom_uid('ExplicitVRLittleEndian') == \
        ExplicitVRLittleEndian
    assert str(profiles.resolve_pydicom_uid('1.2.840.10008.1.2.1')) == \
        '1.2.840.10008.1.2.1'
    with pytest.raises(ValueError):
        profiles.resolve_pydicom_uid('NotAUid')


def test_subst_tokens():
    assert profiles.subst('{{REPO_ROOT}}/x', repo='/r') == '/r/x'
    assert profiles.subst('p={{PORT}}', port=11112) == 'p=11112'
    assert profiles.subst('{{CONFIG}}', config='/c') == '/c'
    # Unset runtime tokens collapse to empty.
    assert profiles.subst('a{{WORKDIR}}b') == 'ab'
    # Non-strings pass through untouched.
    assert profiles.subst(5) == 5


def _shell_functions(filename, names):
    content = (Path(REPO_ROOT) / 'scripts' / filename).read_text()
    return '\n'.join(re.search(
        rf'^{re.escape(name)}\(\) \{{.*?^\}}', content,
        re.MULTILINE | re.DOTALL).group(0) for name in names)


@pytest.mark.skipif(os.name == 'nt' or not shutil.which('bash'), reason='POSIX Bash fixture')
@pytest.mark.parametrize('workers', [['default'], [''], ['main', 'sec1']])
def test_campaign_stats_count_only_active_workers_once(tmp_path, workers):
    active = tmp_path / 'active output'
    for worker in workers:
        directory = active / worker
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'fuzzer_stats').write_text(
            'corpus_count      : 6\nexecs_done        : 123\nedges_found       : 17\n')
    stale = tmp_path / 'fuzz' / 'out' / 'file' / 'default'
    stale.mkdir(parents=True)
    (stale / 'fuzzer_stats').write_text('execs_done : 999999\n')
    script = _shell_functions('campaign.sh', [
        'find_stats_files', 'sum_stats_field', 'max_stats_field'])
    script += '\nmapfile -t selected < <(find_stats_files)\nprintf "%s\\n" "${#selected[@]}"\n'
    script += 'sum_stats_field execs_done "${selected[@]}"\nprintf "\\n"\n'
    script += 'sum_stats_field corpus_count "${selected[@]}"\nprintf "\\n"\n'
    script += 'max_stats_field edges_found "${selected[@]}"\n'
    result = subprocess.run(['bash'], input=script, text=True, capture_output=True,
                            env={**os.environ, 'OUT_DIR': str(active),
                                 'REPO_ROOT': str(tmp_path), 'TARGET': 'file'}, check=True)
    assert result.stdout.splitlines() == [
        str(len(workers)), f'{123 * len(workers):.2f}',
        f'{6 * len(workers):.2f}', '17']


@pytest.mark.skipif(os.name == 'nt' or not shutil.which('bash'), reason='POSIX Bash fixture')
@pytest.mark.parametrize('mode', [[], ['-M', 'main']])
def test_shared_afl_launcher_honors_timeout(tmp_path, mode):
    script = _shell_functions('profile_lib.sh', ['afl_exec'])
    command = ['afl-fuzz', *mode, '-i', 'seeds', '-o', str(tmp_path), '--', 'target', '@@']
    script += '\nafl_exec ' + shlex.join(command) + '\n'
    result = subprocess.run(['bash'], input=script, text=True, capture_output=True,
                            env={**os.environ, 'AFL_TIMEOUT_MS': '2500',
                                 'CSCARE_PRINT_ARGV': '1'}, check=True)
    assert shlex.split(result.stdout) == [command[0], '-t', '2500', *command[1:]]


@pytest.mark.skipif(os.name == 'nt' or not shutil.which('bash'), reason='POSIX Bash fixture')
def test_build_configuration_switch_refuses_stale_objects(tmp_path):
    build = tmp_path / 'build'
    functions = _shell_functions('build_dcmtk.sh', ['prepare_build_directory'])

    def prepare(fingerprint):
        return subprocess.run(['bash'], input=functions + '\nprepare_build_directory '
                              + shlex.join([str(build), fingerprint]),
                              text=True, capture_output=True)

    assert prepare('initial').returncode == 0
    (build / 'CMakeCache.txt').write_text('cached flags')
    (build / 'target').write_bytes(b'preserved binary')
    assert prepare('initial').returncode == 0
    assert prepare('changed').returncode != 0
    assert (build / 'target').read_bytes() == b'preserved binary'
    (build / 'cscare-build-config.sha256').unlink()
    assert prepare('initial').returncode != 0


@pytest.mark.skipif(os.name == 'nt' or not shutil.which('bash'), reason='POSIX Bash fixture')
@pytest.mark.parametrize('requested,symbols,valid', [
    ('1', '__asan_init', True), ('1', '', False),
    ('', '__asan_init', False), ('', '', True),
])
def test_build_checks_effective_sanitizer_symbols(requested, symbols, valid):
    script = _shell_functions('build_dcmtk.sh', ['verify_binary_instrumentation'])
    script += '\nnm() { printf "%s\\n" "$TEST_SYMBOLS"; }\nverify_binary_instrumentation target\n'
    result = subprocess.run(['bash'], input=script, text=True, capture_output=True,
                            env={**os.environ, 'AFL_USE_ASAN': requested,
                                 'AFL_USE_UBSAN': '', 'AFL_USE_MSAN': '',
                                 'TEST_SYMBOLS': symbols})
    assert (result.returncode == 0) is valid


# --------------------------------------------------------------------------
# AE titles / SOP classes / transfer syntaxes WIRED into the seed bytes
# --------------------------------------------------------------------------

def test_associate_rq_carries_profile_identity():
    ser = _load_module('seed_serializer',
                        os.path.join(HARNESS, 'seed_serializer.py'))
    prof = profiles.load_profile('net-dcmqrscp')

    by_name = {fl.name: fl for fl in prof.flows}
    for flow_name in ('echo', 'find', 'move', 'get'):
        flow = by_name[flow_name]
        blob = ser._associate_rq(prof, flow)

        # AE titles parse back out of the A-ASSOCIATE-RQ.
        pkt = c_scare.DICOM(blob)
        rq = pkt[c_scare.A_ASSOCIATE_RQ]
        assert _ae(rq.calling_ae_title) == prof.calling_ae      # C-SCARE-FZ
        assert _ae(rq.called_ae_title) == prof.called_ae        # DCMQRSCP

        # The abstract syntax (SOP class) + transfer syntax UIDs are encoded
        # (ASCII) in the presentation context, so they appear in the bytes.
        assert flow.abstract_syntax.encode() in blob
        for ts in flow.transfer_syntaxes:
            assert ts.encode() in blob


def test_dimse_affected_sop_class_from_profile():
    ser = _load_module('seed_serializer',
                        os.path.join(HARNESS, 'seed_serializer.py'))
    import random
    prof = profiles.load_profile('net-storescp')
    store = next(fl for fl in prof.flows if fl.name == 'store')
    pkt = ser._build_dimse(store, random.Random(1))
    assert pkt.affected_sop_class_uid == store.abstract_syntax
    # Per-flow dimse_kwargs were applied.
    assert pkt.affected_sop_instance_uid == '1.2.3.4.5.6.7.8.9.10'


def test_cstore_flow_carries_dataset_pdv():
    """A C-STORE seed must carry a data PDV, not just the command.

    Command-only seeds never reach the SCP's dataset parser or storage path,
    so every mutation of them stops at the DIMSE layer.
    """
    ser = _load_module('seed_serializer',
                        os.path.join(HARNESS, 'seed_serializer.py'))
    import random
    prof = profiles.load_profile('net-storescp')
    store = next(fl for fl in prof.flows if fl.name == 'store')
    cmd = ser._build_dimse(store, random.Random(1))
    dataset = ser._flow_dataset_bytes(prof, store)
    pkt = c_scare.DICOM(ser._p_data_command_and_dataset(cmd, dataset))
    pdvs = pkt[c_scare.P_DATA_TF].pdv_items

    assert len(pdvs) == 2
    assert pdvs[0].is_command == 1
    assert pdvs[1].is_command == 0
    assert b'\xe0\x7f\x10\x00' in pdvs[1].data  # Pixel Data tag, LE
    # The dataset's SOP Instance UID matches the command's, as a real SCU sends.
    assert b'1.2.3.4.5.6.7.8.9.10' in pdvs[1].data


def test_qr_flows_carry_identifier_datasets():
    """C-FIND/C-MOVE/C-GET seeds must carry the identifier dataset.

    The SCP's matching-key parser sits behind the data PDV; a command-only
    Q/R seed cannot reach it.
    """
    ser = _load_module('seed_serializer',
                        os.path.join(HARNESS, 'seed_serializer.py'))
    prof = profiles.load_profile('net-dcmqrscp')
    for flow_name in ('find', 'move', 'get'):
        flow = next(fl for fl in prof.flows if fl.name == flow_name)
        dataset = ser._flow_dataset_bytes(prof, flow)
        assert b'STUDY' in dataset
        assert b'1.2.826.0.1.3680043.10.543.1' in dataset


def test_dimse_dataset_spec_is_not_passed_to_the_command_packet():
    """`dataset:` describes the data PDV, so it must not leak into the DIMSE
    command's keyword arguments."""
    ser = _load_module('seed_serializer',
                        os.path.join(HARNESS, 'seed_serializer.py'))
    import random
    prof = profiles.load_profile('net-storescp')
    store = next(fl for fl in prof.flows if fl.name == 'store')
    assert 'dataset' in store.dimse_kwargs
    cmd = ser._build_dimse(store, random.Random(1))  # must not raise
    assert cmd.affected_sop_instance_uid == '1.2.3.4.5.6.7.8.9.10'


def test_move_destination_resolves_to_calling_ae():
    prof = profiles.load_profile('net-dcmqrscp')
    move = next(fl for fl in prof.flows if fl.name == 'move')
    assert move.dimse_kwargs['move_destination'] == prof.calling_ae


def test_file_baseline_transfer_syntax_from_profile(tmp_path, monkeypatch):
    import pydicom
    gen = _load_module('gen_file_seeds',
                       os.path.join(HARNESS, 'gen_file_seeds.py'))
    out = tmp_path / 'file'
    monkeypatch.setattr(gen, 'OUT_DIR', out)
    monkeypatch.setattr(gen, 'REPO_ROOT', tmp_path)   # for the progress prints
    gen.main(['file'])

    prof = profiles.load_profile('file')
    for entry in prof.file_transfer_syntaxes:
        ts = profiles.resolve_pydicom_uid(entry['uid'])
        ds = pydicom.dcmread(str(out / f"baseline_{entry['label']}.dcm"))
        assert ds.file_meta.TransferSyntaxUID == ts
        assert ds.file_meta.MediaStorageSOPClassUID == \
            profiles.resolve_pydicom_uid(prof.file_baseline_sop_class)


# --------------------------------------------------------------------------
# dcmqrscp config coherence + triage argv
# --------------------------------------------------------------------------

def test_dcmqrscp_config_ae_coherence():
    prof = profiles.load_profile('net-dcmqrscp')
    cfg, base = greybox._render_config(REPO_ROOT, prof)
    try:
        body = open(cfg).read()
        # HostTable caller uses the calling AE; AETable entry is the called AE.
        assert f'({prof.calling_ae},' in body
        assert prof.called_ae in body
        # The same AE titles the seed A-ASSOCIATE-RQ carries.
        ser = _load_module('seed_serializer',
                           os.path.join(HARNESS, 'seed_serializer.py'))
        echo = next(fl for fl in prof.flows if fl.name == 'echo')
        rq = c_scare.DICOM(ser._associate_rq(prof, echo))[c_scare.A_ASSOCIATE_RQ]
        assert _ae(rq.calling_ae_title) == prof.calling_ae
    finally:
        import shutil
        shutil.rmtree(base, ignore_errors=True)


@pytest.mark.parametrize('target,expected', [
    ('net-storescp', ['S', '7777']),
    ('net-dcmrecv', ['S', '7777', '--output-directory', '/wd',
                     '--eostudy-timeout', '1']),
    ('net-dcmqrscp', ['S', '-c', '/cfg', '7777']),
])
def test_net_server_argv_from_profile(target, expected):
    prof = profiles.load_profile(target)
    argv = greybox._net_server_argv(prof, 'S', 7777, '/wd', '/cfg')
    assert argv == expected
