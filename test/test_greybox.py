# SPDX-License-Identifier: GPL-2.0-only
"""Tests for the grey-box fuzzing bridge (crash triage)."""

import shutil
import stat
import subprocess
import sys
import textwrap

import pytest

from c_scare import AttackVerdict, greybox


def _write_exec(path, body):
    """Write `body` as an executable script run by the test interpreter."""
    path.write_text(f'#!{sys.executable}\n' + textwrap.dedent(body))
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(path)


def _afl_name(name):
    """Return an AFL-like fixture filename that is valid on this platform."""
    return name.replace(':', '_') if sys.platform == 'win32' else name


# A stand-in for AFLNet's aflnet-replay: connect to the server and send the
# input bytes. argv = aflnet-replay <input> <protocol> <port> <host>.
_FAKE_AFLNET_REPLAY = '''\
    import socket, sys, struct
    port, host = int(sys.argv[3]), '127.0.0.1'
    with open(sys.argv[1], "rb") as f:
        framed = f.read()
    length = struct.unpack_from('=I', framed)[0]
    data = framed[4:4 + length]
    try:
        s = socket.create_connection((host, port), timeout=5)
        s.sendall(data or b"X")
        try:
            s.recv(256)
        except OSError:
            pass
        s.close()
    except OSError:
        pass
'''

# A fake instrumented server that faults (prints an ASan report, exits) the
# moment it receives a request — argv[1] is the port.
_FAKE_SERVER_CRASH = '''\
    import socket, sys
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", int(sys.argv[1])))
    srv.listen(8)
    while True:
        conn, _ = srv.accept()
        data = conn.recv(65536)
        conn.close()
        if data:
            sys.stderr.write(
                "==99==ERROR: AddressSanitizer: heap-buffer-overflow "
                "on address 0x1\\n"
                "    #0 0x4 in handleAssoc storescp.cc:42\\n\\n"
                "SUMMARY: AddressSanitizer: heap-buffer-overflow "
                "storescp.cc:42 in handleAssoc\\n")
            sys.stderr.flush()
            sys.exit(1)
'''

# A fake server that survives the replay but reports a leak on its atexit
# scan when the triage shutdown signal arrives.
_FAKE_SERVER_LEAK = '''\
    import signal, socket, sys
    def _on_sigint(signum, frame):
        sys.stderr.write(
            "==55==ERROR: LeakSanitizer: detected memory leaks\\n\\n"
            "Direct leak of 512 byte(s) in 1 object(s) allocated from:\\n"
            "    #0 0x7f in malloc\\n"
            "    #1 0x4a in readPeerList dcmqrcnf.cc:512\\n\\n"
            "SUMMARY: AddressSanitizer: 512 byte(s) leaked in 1 "
            "allocation(s).\\n")
        sys.stderr.flush()
        sys.exit(0)
    signal.signal(signal.SIGINT, _on_sigint)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", int(sys.argv[1])))
    srv.listen(8)
    while True:
        conn, _ = srv.accept()
        conn.recv(65536)
        conn.close()
'''


def _make_afl_out(tmp_path, layout='afl'):
    """Create a fake AFL/AFLNet output directory with two crash files."""
    if layout == 'afl':
        crashes = tmp_path / 'default' / 'crashes'
    else:
        crashes = tmp_path / 'crashes'
    crashes.mkdir(parents=True)
    (crashes / 'README.txt').write_text('afl crash dir readme')
    (crashes / _afl_name('id:000000,sig:06,src:000000')).write_bytes(b'\x00crash-a')
    (crashes / _afl_name('id:000001,sig:11,src:000001')).write_bytes(b'\x00crash-b-longer')
    return crashes


def test_targets_match_campaign_script():
    assert set(greybox.TARGETS) == {
        'file', 'parse', 'xml2dcm', 'json2dcm', 'dcmgpdir', 'dcmj2pnm',
        'net-storescp', 'net-dcmrecv', 'net-dcmqrscp', 'scu',
    }


def test_network_message_framing_preserves_malformed_raw_bytes():
    import struct
    raw = b'\x01\x00\x00\x00\x00\x02AB' + b'\xff\x00\xff\xff\xff\xffbroken'
    messages = greybox.network_messages(raw)
    assert b''.join(messages) == raw
    framed = b''.join(struct.pack('=I', len(message)) + message for message in messages)
    assert greybox.network_messages(framed, replayable=True) == messages
    with pytest.raises(ValueError):
        greybox.network_messages(framed[:-1], replayable=True)


def test_network_discovery_prefers_recorded_message_boundaries(tmp_path):
    for bucket in ('crashes', 'replayable-crashes'):
        folder = tmp_path / bucket
        folder.mkdir()
        (folder / 'id0').write_bytes(b'input')
    selected = greybox._network_inputs(str(tmp_path), False, False)
    assert selected == [str(tmp_path / 'replayable-crashes' / 'id0')]


@pytest.mark.parametrize('bucket', ['crashes', 'queue'])
def test_unfinished_replay_never_becomes_clean(monkeypatch, tmp_path, bucket):
    folder = tmp_path / bucket
    folder.mkdir()
    artifact = folder / 'id0'
    artifact.write_bytes(b'input')
    monkeypatch.setattr(greybox, '_replay', lambda *args, **kwargs:
                        (None, 'c-scare replay timeout after 1s'))
    result = greybox.triage([str(artifact)], cmd=['fake'])[0]
    assert result.verdict is AttackVerdict.INCONCLUSIVE
    assert result.monitor_reports[0].finding_type == 'timeout:replay'


def test_desocket_replay_requires_explicit_preload(tmp_path):
    artifact = tmp_path / 'id0'
    artifact.write_bytes(b'input')
    result = greybox.triage([str(artifact)], cmd=['storescu'], input_mode='stdin-desock')[0]
    assert result.verdict is AttackVerdict.TOOL_ERROR


def test_desocket_replay_passes_stdin_and_explicit_preload(monkeypatch, tmp_path):
    from unittest.mock import Mock
    artifact = tmp_path / 'id0'
    artifact.write_bytes(b'server response')
    preload = tmp_path / 'desock.so'
    preload.write_bytes(b'test library placeholder')
    execute = Mock(return_value=subprocess.CompletedProcess([], 0, b'', b''))
    monkeypatch.setattr(greybox.sys, 'platform', 'linux')
    monkeypatch.setattr(greybox.subprocess, 'run', execute)
    result = greybox.triage(
        [str(artifact)], cmd=['storescu', '127.0.0.1', '104', 'image.dcm'],
        input_mode='stdin-desock', preload=str(preload))[0]
    assert result.verdict is AttackVerdict.CLEAN
    assert execute.call_args.args[0] == ['storescu', '127.0.0.1', '104', 'image.dcm']
    assert execute.call_args.kwargs['input'] == b'server response'
    assert execute.call_args.kwargs['env']['LD_PRELOAD'] == str(preload.resolve())


def test_desocket_replay_refuses_unsupported_platform(monkeypatch, tmp_path):
    from unittest.mock import Mock
    execute = Mock()
    monkeypatch.setattr(greybox.sys, 'platform', 'win32')
    monkeypatch.setattr(greybox.subprocess, 'run', execute)
    code, output = greybox._replay(
        ['storescu'], 'input', 1, input_mode='stdin-desock', preload='desock.so')
    assert code is None
    assert 'requires Linux' in output
    execute.assert_not_called()


def test_network_replay_failure_is_not_clean(monkeypatch, tmp_path):
    artifact = tmp_path / 'id0'
    artifact.write_bytes(b'input')
    monkeypatch.setattr(greybox, '_replay_net', lambda *args:
                        (None, 'replay failed: aflnet-replay exit 1'))
    result = greybox.triage([str(artifact)], cmd=['storescp'],
                            net_target='net-storescp')[0]
    assert result.verdict is AttackVerdict.TOOL_ERROR
    assert result.monitor_reports[0].finding_type == 'triage:replay_error'


def test_standalone_verifier_deduplicates_by_execution(monkeypatch, tmp_path):
    import importlib.util
    from pathlib import Path
    from unittest.mock import Mock
    specification = importlib.util.spec_from_file_location(
        'verify_afl_findings', Path(greybox.repo_root()) / 'scripts' / 'verify_afl_findings.py')
    verifier = importlib.util.module_from_spec(specification)
    monkeypatch.setitem(sys.modules, specification.name, verifier)
    specification.loader.exec_module(verifier)
    nodes = [verifier.FuzzerNode(str(tmp_path / name), [binary, '@@'], None, None)
             for name, binary in [('first', 'target-A'), ('second', 'target-B'),
                                  ('third', 'target-A')]]
    monkeypatch.setattr(verifier, 'discover_nodes', lambda root: nodes)
    monkeypatch.setattr(verifier, 'discover_artifacts', lambda node, include_queue: [
        verifier.Artifact(0, str(Path(node.path) / 'crashes' / 'id0'),
                          node.path, 'crash', 'same-input-digest', 4)])
    execute = Mock(return_value=subprocess.CompletedProcess([], 0, b'', b''))
    monkeypatch.setattr(verifier.subprocess, 'run', execute)
    reports = Mock()
    monkeypatch.setattr(verifier, 'write_reports', reports)
    monkeypatch.setattr(verifier, 'print_summary', lambda *args: None)
    assert verifier.main([str(tmp_path), '--quiet', '--save-logs', 'none']) == 0
    assert execute.call_count == 2
    results = reports.call_args.args[3]
    assert results[1].command[0] == 'target-B'
    assert results[1].duplicate_of is None
    assert results[2].duplicate_of == 1


def test_standalone_verifier_does_not_accept_sanitizer_mentions():
    import importlib.util
    from pathlib import Path
    specification = importlib.util.spec_from_file_location(
        'verify_afl_findings', Path(greybox.repo_root()) / 'scripts' / 'verify_afl_findings.py')
    verifier = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = verifier
    specification.loader.exec_module(verifier)
    assert verifier.classify('crash', 0, False, 'Completed without AddressSanitizer errors')[1] is False
    assert verifier.classify('crash', 200, False, '')[1] is False
    assert verifier.classify('crash', None, True, '')[1] is False
    assert verifier.classify('hang', None, True, '')[1] is True


def test_remote_replay_cli_forwards_explicit_endpoint(monkeypatch, tmp_path):
    from unittest.mock import Mock
    from c_scare import runner
    replay = Mock(return_value=[])
    monkeypatch.setattr(greybox, 'replay_stream', replay)
    assert runner.main(['greybox', 'replay', 'input.raw', '--host', '192.0.2.1',
                        '--port', '104', '--replayable']) == 0
    assert replay.call_args.args == ('input.raw', '192.0.2.1', 104)
    assert replay.call_args.kwargs['replayable'] is True


def test_run_explicit_target_overrides_inherited_profile(monkeypatch, tmp_path):
    scripts = tmp_path / 'scripts'
    scripts.mkdir()
    (scripts / greybox.TARGETS['file']).write_text('')
    calls = {}
    monkeypatch.setenv('CSCARE_PROFILE', 'net-dcmrecv')
    monkeypatch.setattr(
        greybox.subprocess, 'call',
        lambda argv, env: calls.update(argv=argv, env=env) or 0)

    assert greybox.run('file', repo=str(tmp_path)) == 0

    assert calls['env']['CSCARE_PROFILE'] == 'file'


def test_missing_harness_explains_source_checkout_requirement(monkeypatch, tmp_path, capsys):
    from c_scare import runner
    monkeypatch.setattr(greybox, 'repo_root', lambda: str(tmp_path))
    assert runner.main(['greybox', 'run', 'file']) == 1
    assert 'editable C-SCARE source checkout' in capsys.readouterr().out


def test_list_crashes_afl_layout(tmp_path):
    _make_afl_out(tmp_path, 'afl')
    crashes = greybox.list_crashes(str(tmp_path))
    assert len(crashes) == 2
    assert all('README' not in c for c in crashes)


def test_list_crashes_aflnet_layout(tmp_path):
    _make_afl_out(tmp_path, 'aflnet')
    crashes = greybox.list_crashes(str(tmp_path))
    assert len(crashes) == 2


def test_triage_inventory_without_binary(tmp_path):
    _make_afl_out(tmp_path, 'afl')
    crashes = greybox.list_crashes(str(tmp_path))
    results = greybox.triage(crashes)
    assert len(results) == 2
    assert all(r.category == 'greybox' for r in results)
    # No binary supplied -> inventory only, no findings.
    assert all(r.verdict is AttackVerdict.INCONCLUSIVE for r in results)
    assert all(r.metadata['size'] > 0 for r in results)


def test_triage_replays_crash_through_binary(tmp_path):
    # A fake target that emits an ASan report and exits non-zero.
    fake = tmp_path / 'fake_target.py'
    fake.write_text(textwrap.dedent('''\
        import sys
        sys.stderr.write(
            "==123==ERROR: AddressSanitizer: heap-buffer-overflow on addr 0x1\\n"
            "    #0 0x4 in parse foo.c:9\\n"
            "    #1 0x5 in main bar.c:2\\n\\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow foo.c:9 in parse\\n"
        )
        sys.exit(1)
    '''))
    crash_dir = tmp_path / 'crashes'
    crash_dir.mkdir()
    (crash_dir / _afl_name('id:000000,sig:06')).write_bytes(b'bad-input')

    crashes = greybox.list_crashes(str(tmp_path))
    results = greybox.triage(
        crashes, cmd=[sys.executable, str(fake), '@@'], timeout=20,
    )
    assert len(results) == 1
    finding = results[0]
    assert finding.verdict is AttackVerdict.FINDING
    assert finding.monitor_reports
    assert 'heap-buffer-overflow' in finding.monitor_reports[0].finding_type


def test_clean_replay_is_not_an_error(tmp_path):
    import json
    from c_scare.runner import write_sarif

    target = tmp_path / 'clean_target.py'
    target.write_text('raise SystemExit(0)\n')
    crash_dir = tmp_path / 'crashes'
    crash_dir.mkdir()
    (crash_dir / _afl_name('id:000000,sig:06')).write_bytes(b'input')

    result = greybox.triage(
        greybox.list_crashes(str(tmp_path)),
        cmd=[sys.executable, str(target), '@@'],
    )[0]

    assert result.verdict is AttackVerdict.CLEAN
    assert result.monitor_reports == []
    sarif_path = tmp_path / 'clean.sarif'
    write_sarif([result], str(sarif_path))
    sarif = json.loads(sarif_path.read_text())
    assert sarif['runs'][0]['results'][0]['level'] == 'none'


@pytest.mark.parametrize('verdict,expected', [
    ('finding', 'FINDING'),
    ('tool_error', 'ERROR'),
    ('clean', 'NO FINDING'),
    ('inconclusive', 'INCONCLUSIVE'),
])
def test_console_result_labels_are_unambiguous(verdict, expected, capsys):
    from c_scare.attacks import AttackResult, AttackVerdict
    from c_scare.runner import print_result

    result = AttackResult(
        name='case', category='greybox', payload=b'', description='case',
        expected_behavior='remain healthy', verdict=AttackVerdict(verdict))

    print_result(result)

    assert capsys.readouterr().out.startswith(expected)


def test_triage_to_sarif_writes_report(tmp_path):
    _make_afl_out(tmp_path, 'afl')
    sarif_path = tmp_path / 'out.sarif'
    greybox.triage_to_sarif(str(tmp_path), sarif_path=str(sarif_path))
    assert sarif_path.exists()
    import json
    doc = json.loads(sarif_path.read_text())
    assert doc['version'] == '2.1.0'
    assert len(doc['runs'][0]['results']) == 2


def test_list_queue(tmp_path):
    """list_queue enumerates queue inputs, skipping AFL's .state metadata."""
    queue = tmp_path / 'default' / 'queue'
    queue.mkdir(parents=True)
    (queue / '.state').mkdir()
    (queue / '.state' / 'redundant_edges').write_text('afl metadata')
    (queue / _afl_name('id:000000,orig:seed')).write_bytes(b'q-a')
    (queue / _afl_name('id:000001,src:000000')).write_bytes(b'q-b-longer')
    inputs = greybox.list_queue(str(tmp_path))
    assert len(inputs) == 2
    assert all('.state' not in i for i in inputs)


def test_list_hangs(tmp_path):
    """list_hangs enumerates saved AFL hangs and skips README files."""
    hangs = tmp_path / 'worker0' / 'hangs'
    hangs.mkdir(parents=True)
    (hangs / 'README.txt').write_text('afl metadata')
    (hangs / _afl_name('id:000000,src:000001')).write_bytes(b'hang-a')
    (hangs / _afl_name('id:000001,src:000002')).write_bytes(b'hang-b')
    inputs = greybox.list_hangs(str(tmp_path))
    assert len(inputs) == 2
    assert all('README' not in i for i in inputs)


def test_triage_to_sarif_include_hangs(tmp_path):
    """include_hangs replays saved hangs and flags reproduced timeouts."""
    fake = tmp_path / 'slow_target.py'
    fake.write_text(textwrap.dedent('''\
        import time
        time.sleep(2)
    '''))
    hangs = tmp_path / 'default' / 'hangs'
    hangs.mkdir(parents=True)
    (hangs / _afl_name('id:000000,src:000001')).write_bytes(b'slow-input')

    results = greybox.triage_to_sarif(
        str(tmp_path), cmd=[sys.executable, str(fake), '@@'],
        timeout=0.1, include_hangs=True,
    )
    assert len(results) == 1
    assert results[0].metadata['kind'] == 'hang'
    assert results[0].verdict is AttackVerdict.FINDING
    assert results[0].monitor_reports[0].finding_type == 'timeout:replay'


def test_triage_detects_memory_leak(tmp_path):
    """A clean-exit replay that leaks is classified as an lsan finding."""
    fake = tmp_path / 'leaky_target.py'
    fake.write_text(textwrap.dedent('''\
        import sys
        sys.stderr.write(
            "==45678==ERROR: LeakSanitizer: detected memory leaks\\n\\n"
            "Direct leak of 1024 byte(s) in 1 object(s) allocated from:\\n"
            "    #0 0x7f in malloc\\n"
            "    #1 0x4a in readPeerList dcmqrcnf.cc:512\\n\\n"
            "SUMMARY: AddressSanitizer: 1024 byte(s) leaked in 1 allocation(s).\\n"
        )
        sys.exit(0)
    '''))
    queue = tmp_path / 'queue'
    queue.mkdir()
    (queue / _afl_name('id:000000,orig:seed')).write_bytes(b'leak-input')

    results = greybox.triage(
        greybox.list_queue(str(tmp_path)),
        cmd=[sys.executable, str(fake), '@@'], timeout=20,
    )
    assert len(results) == 1
    r = results[0]
    assert r.verdict is AttackVerdict.FINDING
    assert r.metadata['kind'] == 'queue'
    assert r.monitor_reports
    assert 'lsan:memory-leak' in r.monitor_reports[0].finding_type


def test_triage_to_sarif_include_queue(tmp_path):
    """include_queue folds queue inputs into the triaged set."""
    _make_afl_out(tmp_path, 'afl')          # 2 crash inputs
    queue = tmp_path / 'default' / 'queue'
    queue.mkdir(parents=True)
    (queue / _afl_name('id:000000,orig:seed')).write_bytes(b'q-a')
    crashes_only = greybox.triage_to_sarif(str(tmp_path))
    with_queue = greybox.triage_to_sarif(str(tmp_path), include_queue=True)
    assert len(crashes_only) == 2
    assert len(with_queue) == 3


def test_triage_env_forces_full_report(monkeypatch):
    """Triage overrides a campaign's throughput-tuned sanitizer options."""
    # A campaign runs with the symbolizer off and leak detection off.
    monkeypatch.setenv('ASAN_OPTIONS', 'symbolize=0:detect_leaks=0')
    monkeypatch.delenv('UBSAN_OPTIONS', raising=False)
    monkeypatch.delenv('MSAN_OPTIONS', raising=False)
    env = greybox._triage_env()
    # Last-wins: the forced values land after the inherited campaign ones.
    assert env['ASAN_OPTIONS'].endswith('detect_leaks=1:symbolize=1')
    assert 'symbolize=0' in env['ASAN_OPTIONS']
    assert 'print_stacktrace=1' in env['UBSAN_OPTIONS']
    assert 'symbolize=1' in env['MSAN_OPTIONS']


def test_triage_multiple_workers(tmp_path):
    """Each input is replayed through every worker; findings merge (SAND)."""
    asan_fake = tmp_path / 'asan_worker.py'
    asan_fake.write_text(textwrap.dedent('''\
        import sys
        sys.stderr.write(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on addr 0x1\\n"
            "    #0 0x4 in parse foo.c:9\\n\\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow foo.c:9 in parse\\n"
        )
        sys.exit(1)
    '''))
    ubsan_fake = tmp_path / 'ubsan_worker.py'
    ubsan_fake.write_text(textwrap.dedent('''\
        import sys
        sys.stderr.write(
            "foo.c:42:7: runtime error: signed integer overflow: 1 + 1\\n"
            "    #0 0x9 in parse foo.c:42:7\\n"
        )
        sys.exit(0)
    '''))
    crash_dir = tmp_path / 'crashes'
    crash_dir.mkdir()
    (crash_dir / _afl_name('id:000000,sig:06')).write_bytes(b'bad-input')

    results = greybox.triage(
        greybox.list_crashes(str(tmp_path)),
        cmds=[[sys.executable, str(asan_fake), '@@'],
              [sys.executable, str(ubsan_fake), '@@']],
        timeout=20,
    )
    assert len(results) == 1
    r = results[0]
    assert r.verdict is AttackVerdict.FINDING
    kinds = ' '.join(rep.finding_type for rep in r.monitor_reports)
    assert 'asan:heap-buffer-overflow' in kinds
    assert 'ubsan' in kinds
    # One exit code recorded per worker.
    assert isinstance(r.metadata['exit_code'], list)
    assert len(r.metadata['exit_code']) == 2


def test_find_san_workers(tmp_path):
    """find_san_workers locates one worker binary per build-san-* tree."""
    import stat
    fuzz = tmp_path / 'fuzz'
    for san in ('address', 'undefined'):
        bindir = fuzz / f'build-san-{san}' / 'bin'
        bindir.mkdir(parents=True)
        binpath = bindir / 'dcm2pnm'
        binpath.write_text('#!/bin/sh\n')
        binpath.chmod(binpath.stat().st_mode | stat.S_IEXEC)

    workers = greybox.find_san_workers('dcm2pnm', repo=str(tmp_path))
    assert len(workers) == 2
    assert any('build-san-address' in w for w in workers)
    assert any('build-san-undefined' in w for w in workers)
    # A binary that was never built yields no workers.
    assert greybox.find_san_workers('nonexistent', repo=str(tmp_path)) == []


def _net_repo(tmp_path, replay_body=_FAKE_AFLNET_REPLAY):
    """Build a fake repo tree with an aflnet-replay stand-in."""
    aflnet = tmp_path / 'fuzz' / 'aflnet'
    aflnet.mkdir(parents=True)
    _write_exec(aflnet / 'aflnet-replay', replay_body)
    return tmp_path


def test_discover_replay_commands_from_afl_metadata(tmp_path):
    """Triage should recover the target argv from AFL's own metadata.

    Retyping the binary and its arguments is where triage most often goes
    wrong: replay a crash through a different argv than the campaign used and
    the finding does not reproduce.
    """
    node = tmp_path / 'default'
    (node / 'crashes').mkdir(parents=True)
    (node / 'cmdline').write_text('/fuzz/build-llvm/dcm2pnm\n@@\n/tmp/out.pnm\n')
    (node / 'fuzzer_setup').write_text(
        "# command line\n"
        "'afl-fuzz' '-i' 'seeds' '-o' 'out' '-m' 'none' '--' "
        "'/fuzz/build-llvm/dcm2pnm' '@@' '/tmp/out.pnm'\n")

    assert greybox.discover_replay_commands(str(tmp_path)) == [
        ['/fuzz/build-llvm/dcm2pnm', '@@', '/tmp/out.pnm'],
    ]


def test_discover_replay_commands_prefers_the_sand_worker(tmp_path):
    """A SAND campaign's worker binary produces the sanitizer report the
    native binary cannot, so it must be triaged first."""
    node = tmp_path / 'default'
    (node / 'crashes').mkdir(parents=True)
    (node / 'fuzzer_setup').write_text(
        "Command line: 'afl-fuzz' '-i' 'seeds' '-o' 'out' "
        "'-w' '/fuzz/build-san-address/dcm2pnm' '--' "
        "'/fuzz/build-llvm/dcm2pnm' '@@' '/tmp/out.pnm'\n")

    assert greybox.discover_replay_commands(str(tmp_path)) == [
        ['/fuzz/build-san-address/dcm2pnm', '@@', '/tmp/out.pnm'],
        ['/fuzz/build-llvm/dcm2pnm', '@@', '/tmp/out.pnm'],
    ]


def test_discover_replay_commands_without_metadata(tmp_path):
    (tmp_path / 'crashes').mkdir()
    assert greybox.discover_replay_commands(str(tmp_path)) == []


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX executable-script replay fixture')
def test_triage_net_replays_crash(tmp_path):
    """A network input that faults the instrumented server is triaged."""
    repo = _net_repo(tmp_path)
    server = _write_exec(tmp_path / 'fake_storescp', _FAKE_SERVER_CRASH)
    out = repo / 'fuzz' / 'out' / 'net-storescp'
    crashes = out / 'crashes'
    crashes.mkdir(parents=True)
    (crashes / _afl_name('id:000000,sig:11')).write_bytes(b'\x01\x00\x00\x00stream')

    results = greybox.triage(
        greybox.list_crashes(str(out)),
        cmds=[[server]], net_target='net-storescp',
        repo=str(repo), timeout=15,
    )
    assert len(results) == 1
    r = results[0]
    assert r.verdict is AttackVerdict.FINDING
    kinds = ' '.join(rep.finding_type for rep in r.monitor_reports)
    assert 'asan:heap-buffer-overflow' in kinds


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX executable-script replay fixture')
def test_triage_net_leak_on_shutdown(tmp_path):
    """A server that survives the replay still surfaces an atexit leak."""
    repo = _net_repo(tmp_path)
    server = _write_exec(tmp_path / 'fake_dcmqrscp', _FAKE_SERVER_LEAK)
    out = repo / 'fuzz' / 'out' / 'net-storescp'
    queue = out / 'queue'
    queue.mkdir(parents=True)
    (queue / _afl_name('id:000000,orig:seed')).write_bytes(b'leak-stream')

    results = greybox.triage(
        greybox.list_queue(str(out)),
        cmds=[[server]], net_target='net-storescp',
        repo=str(repo), timeout=15,
    )
    assert len(results) == 1
    r = results[0]
    assert r.verdict is AttackVerdict.FINDING
    # The shutdown we initiated must not itself register as a crash.
    kinds = ' '.join(rep.finding_type for rep in r.monitor_reports)
    assert 'lsan:memory-leak' in kinds
    assert 'crash:' not in kinds


def test_triage_net_missing_aflnet_replay(tmp_path):
    """Network triage degrades cleanly when aflnet-replay is absent."""
    server = _write_exec(tmp_path / 'fake_storescp', _FAKE_SERVER_CRASH)
    crashes = tmp_path / 'crashes'
    crashes.mkdir()
    (crashes / _afl_name('id:000000,sig:11')).write_bytes(b'data')

    results = greybox.triage(
        greybox.list_crashes(str(tmp_path)),
        cmds=[[server]], net_target='net-storescp', repo=str(tmp_path),
    )
    assert len(results) == 1
    # Missing replay infrastructure is a tool error, not a target finding.
    assert results[0].verdict is AttackVerdict.TOOL_ERROR
    assert results[0].monitor_reports[0].finding_type == 'triage:replay_error'


def test_triage_net_readiness_failure_is_tool_error(monkeypatch, tmp_path):
    crash = tmp_path / _afl_name('id:000000,sig:11')
    crash.write_bytes(b'data')
    monkeypatch.setattr(
        greybox, '_replay_net',
        lambda *args: (None, 'server readiness failed: exited before listen'))

    result = greybox.triage(
        [str(crash)], cmds=[['server']], net_target='net-storescp')[0]

    assert result.verdict is AttackVerdict.TOOL_ERROR
    assert result.monitor_reports[0].finding_type == 'triage:replay_error'


def test_triage_rejects_unknown_net_target(tmp_path):
    crashes = tmp_path / 'crashes'
    crashes.mkdir()
    (crashes / _afl_name('id:000000')).write_bytes(b'x')
    with pytest.raises(ValueError):
        greybox.triage(greybox.list_crashes(str(tmp_path)),
                       cmds=[['/bin/true']], net_target='net-bogus')


@pytest.mark.skipif(shutil.which('gcc') is None, reason='gcc not available')
def test_triage_real_asan_binary(tmp_path):
    """End-to-end: replay a crash through a real ASan-instrumented binary."""
    src = tmp_path / 'target.c'
    src.write_text(textwrap.dedent('''\
        #include <stdio.h>
        int main(int argc, char **argv) {
            if (argc < 2) return 0;
            FILE *f = fopen(argv[1], "rb");
            if (!f) return 0;
            char buf[8];
            size_t n = fread(buf, 1, 4096, f);  /* overflow if input > 8 */
            fclose(f);
            return (int)n;
        }
    '''))
    binary = tmp_path / 'asan_target'
    subprocess.run(
        ['gcc', '-fsanitize=address', '-g', '-o', str(binary), str(src)],
        check=True,
    )
    crash_dir = tmp_path / 'crashes'
    crash_dir.mkdir()
    (crash_dir / _afl_name('id:000000,sig:06')).write_bytes(b'A' * 40)

    results = greybox.triage(
        greybox.list_crashes(str(tmp_path)),
        cmd=[str(binary), '@@'], timeout=30,
    )
    assert len(results) == 1
    assert results[0].verdict is AttackVerdict.FINDING
    kinds = ' '.join(r.finding_type for r in results[0].monitor_reports)
    assert 'overflow' in kinds
