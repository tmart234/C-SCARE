#!/usr/bin/env python3
"""Replay AFL/AFL++ finding artifacts and report which ones reproduce.

The script is intentionally standalone: point it at an AFL output tree and it
recursively finds worker directories, crash/hang artifacts, replay commands,
and optional SAND sanitizer workers from AFL's metadata files.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, asdict
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c_scare.monitor import check_exit_code, parse_sanitizer_output


ARTIFACT_DIRS = ("crashes", "hangs", "queue")
SKIP_DIRS = {".synced", ".state", "plot_data"}
SANITIZER_RE = re.compile(
    r"AddressSanitizer|UndefinedBehaviorSanitizer|MemorySanitizer|"
    r"LeakSanitizer|runtime error:|DEADLYSIGNAL|SUMMARY: .*Sanitizer|"
    r"heap-use-after-free|stack-buffer-overflow|stack-overflow|SEGV|ABRT",
    re.IGNORECASE,
)
SUMMARY_RE = re.compile(r"^(SUMMARY: .+)$", re.MULTILINE)
FRAME_RE = re.compile(r"^\s*#0\s+.+$", re.MULTILINE)


@dataclass(frozen=True)
class FuzzerNode:
    path: str
    native_cmd: Optional[List[str]]
    worker_cmd: Optional[List[str]]
    target_hash: Optional[str]


@dataclass(frozen=True)
class Artifact:
    id: int
    path: str
    node: str
    bucket: str
    sha256: str
    size: int


@dataclass
class ReplayResult:
    id: int
    path: str
    node: str
    bucket: str
    sha256: str
    size: int
    status: str
    verified: bool
    returncode: Optional[int]
    replay_seconds: float
    command: Optional[List[str]]
    signature: str
    log_path: Optional[str]
    duplicate_of: Optional[int]


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_artifact_dir(name: str, include_queue: bool) -> bool:
    if name == "queue":
        return include_queue
    return name == "crashes" or name.startswith("crashes.") or name == "hangs" or name.startswith("hangs.")


def bucket_from_dir(name: str) -> str:
    if name.startswith("crashes"):
        return "crash"
    if name.startswith("hangs"):
        return "hang"
    return "queue"


def split_cmdline_file(text: str) -> Optional[List[str]]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    if len(lines) == 1:
        try:
            return shlex.split(lines[0])
        except ValueError:
            return lines
    return lines


def parse_fuzzer_setup(text: str) -> Tuple[Optional[List[str]], Optional[List[str]]]:
    command_line = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("'") or stripped.startswith('"'):
            command_line = stripped
            break
    if not command_line:
        return None, None

    try:
        afl_argv = shlex.split(command_line)
    except ValueError:
        return None, None

    native_cmd = None
    worker_cmd = None
    if "--" in afl_argv:
        marker = afl_argv.index("--")
        native_cmd = afl_argv[marker + 1 :]

    worker = None
    for index, token in enumerate(afl_argv[:-1]):
        if token == "-w":
            worker = afl_argv[index + 1]
            break
    if worker:
        if native_cmd and len(native_cmd) > 1:
            worker_cmd = [worker] + native_cmd[1:]
        else:
            worker_cmd = [worker, "@@"]

    return native_cmd, worker_cmd


def discover_nodes(root: Path) -> List[FuzzerNode]:
    nodes: List[FuzzerNode] = []
    for current, dirs, files in os.walk(root):
        dirs[:] = [
            name
            for name in dirs
            if name not in SKIP_DIRS and not is_artifact_dir(name, include_queue=True)
        ]
        file_set = set(files)
        if not ({"fuzzer_stats", "cmdline", "fuzzer_setup"} & file_set):
            continue

        path = Path(current)
        native_cmd = split_cmdline_file(read_text(path / "cmdline"))
        worker_cmd = None
        setup_native, setup_worker = parse_fuzzer_setup(read_text(path / "fuzzer_setup"))
        if setup_native:
            native_cmd = setup_native
        if setup_worker:
            worker_cmd = setup_worker
        target_hash = read_text(path / "target_hash").strip() or None
        nodes.append(
            FuzzerNode(
                path=str(path),
                native_cmd=native_cmd,
                worker_cmd=worker_cmd,
                target_hash=target_hash,
            )
        )
    return sorted(nodes, key=lambda node: node.path)


def discover_artifacts(node: FuzzerNode, include_queue: bool) -> List[Artifact]:
    artifacts: List[Artifact] = []
    node_path = Path(node.path)
    for current, dirs, files in os.walk(node_path):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        current_path = Path(current)
        if not is_artifact_dir(current_path.name, include_queue):
            continue
        bucket = bucket_from_dir(current_path.name)
        for name in sorted(files):
            if name == "README.txt":
                continue
            path = current_path / name
            if not path.is_file():
                continue
            try:
                size = path.stat().st_size
                digest = sha256_file(path)
            except OSError:
                continue
            artifacts.append(
                Artifact(
                    id=-1,
                    path=str(path),
                    node=node.path,
                    bucket=bucket,
                    sha256=digest,
                    size=size,
                )
            )
    return artifacts


def merge_sanitizer_env() -> Dict[str, str]:
    env = dict(os.environ)
    forced = {
        "ASAN_OPTIONS": "abort_on_error=1:symbolize=1:detect_leaks=1:halt_on_error=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:symbolize=1:halt_on_error=1",
        "MSAN_OPTIONS": "symbolize=1:halt_on_error=1",
    }
    for key, value in forced.items():
        inherited = env.get(key)
        env[key] = f"{inherited}:{value}" if inherited else value
    return env


def apply_input_placeholder(command: Sequence[str], artifact: str) -> List[str]:
    argv = [artifact if token == "@@" else token for token in command]
    if "@@" not in command:
        argv.append(artifact)
    return argv


def resolve_command(
    node: FuzzerNode,
    binary: Optional[str],
    worker: Optional[str],
    extra_args: Sequence[str],
    command: Optional[str],
) -> Optional[List[str]]:
    if command:
        return shlex.split(command)

    discovered = node.worker_cmd or node.native_cmd
    discovered_args = discovered[1:] if discovered and len(discovered) > 1 else ["@@"]

    if worker:
        return [worker] + list(extra_args or discovered_args)
    if binary:
        return [binary] + list(extra_args or discovered_args)
    return discovered


def classify(
    bucket: str,
    returncode: Optional[int],
    timed_out: bool,
    output: str,
) -> Tuple[str, bool, str]:
    findings = parse_sanitizer_output(output)
    if findings:
        finding = findings[0]
        signature = finding.summary
        if finding.stack_trace:
            signature += ' | ' + finding.stack_trace.splitlines()[0].strip()
        return 'VERIFIED_SANITIZER', True, signature

    if timed_out:
        return ('VERIFIED_TIMEOUT' if bucket == 'hang' else 'UNVERIFIED_TIMEOUT',
                bucket == 'hang', 'timeout')
    crash = check_exit_code(returncode)
    if crash:
        return f'VERIFIED_SIGNAL_{crash.error_kind}', True, crash.summary
    if returncode not in (0, None):
        return "UNVERIFIED_NONZERO", False, f"exit {returncode} without sanitizer signal"
    if bucket == "hang":
        return "UNVERIFIED_CLEAN_HANG", False, "clean exit while replaying hang artifact"
    return "UNVERIFIED_CLEAN", False, "clean exit"


def replay_artifact(
    artifact: Artifact,
    command: Optional[List[str]],
    timeout: float,
    cwd: Optional[str],
    report_dir: Path,
    save_logs: str,
    duplicate_of: Optional[int] = None,
    cached: Optional[ReplayResult] = None,
) -> ReplayResult:
    if duplicate_of is not None and cached is not None:
        return ReplayResult(
            id=artifact.id,
            path=artifact.path,
            node=artifact.node,
            bucket=artifact.bucket,
            sha256=artifact.sha256,
            size=artifact.size,
            status=cached.status,
            verified=cached.verified,
            returncode=cached.returncode,
            replay_seconds=0.0,
            command=cached.command,
            signature=f"duplicate of finding {duplicate_of}: {cached.signature}",
            log_path=cached.log_path,
            duplicate_of=duplicate_of,
        )

    if not command:
        return ReplayResult(
            id=artifact.id,
            path=artifact.path,
            node=artifact.node,
            bucket=artifact.bucket,
            sha256=artifact.sha256,
            size=artifact.size,
            status="UNVERIFIED_NO_REPLAY_COMMAND",
            verified=False,
            returncode=None,
            replay_seconds=0.0,
            command=None,
            signature="no replay command found; pass --binary, --worker, or --cmd",
            log_path=None,
            duplicate_of=None,
        )

    argv = apply_input_placeholder(command, artifact.path)
    started = _dt.datetime.now(tz=_dt.timezone.utc)
    output = ""
    returncode: Optional[int] = None
    timed_out = False
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            cwd=cwd,
            env=merge_sanitizer_env(),
            check=False,
        )
        returncode = proc.returncode
        output = proc.stdout.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_output = (exc.stdout or b"") + (exc.stderr or b"")
        output = raw_output.decode("utf-8", errors="replace")
    except OSError as exc:
        output = str(exc)
        status = "UNVERIFIED_REPLAY_ERROR"
        return ReplayResult(
            id=artifact.id,
            path=artifact.path,
            node=artifact.node,
            bucket=artifact.bucket,
            sha256=artifact.sha256,
            size=artifact.size,
            status=status,
            verified=False,
            returncode=None,
            replay_seconds=0.0,
            command=argv,
            signature=output,
            log_path=None,
            duplicate_of=None,
        )
    ended = _dt.datetime.now(tz=_dt.timezone.utc)
    replay_seconds = (ended - started).total_seconds()
    status, verified, signature = classify(artifact.bucket, returncode, timed_out, output)

    log_path = None
    should_save = save_logs == "all" or (save_logs == "verified" and verified)
    if should_save:
        logs_dir = report_dir / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        log_file = logs_dir / f"finding-{artifact.id:05d}.log"
        log_file.write_text(
            "command: " + shlex.join(argv) + "\n"
            "status: " + status + "\n"
            "signature: " + signature + "\n"
            "\n--- output ---\n"
            + output,
            encoding="utf-8",
            errors="replace",
        )
        log_path = str(log_file)

    return ReplayResult(
        id=artifact.id,
        path=artifact.path,
        node=artifact.node,
        bucket=artifact.bucket,
        sha256=artifact.sha256,
        size=artifact.size,
        status=status,
        verified=verified,
        returncode=returncode,
        replay_seconds=replay_seconds,
        command=argv,
        signature=signature,
        log_path=log_path,
        duplicate_of=None,
    )


def rel(path: str, root: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(root.resolve()))
    except (OSError, ValueError):
        return path


def write_reports(report_dir: Path, root: Path, nodes: List[FuzzerNode], results: List[ReplayResult]) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "schema": 1,
        "root": str(root),
        "generated_at": _dt.datetime.now(tz=_dt.timezone.utc).isoformat(),
        "nodes": [asdict(node) for node in nodes],
        "results": [asdict(result) for result in results],
    }
    (report_dir / "verification-results.json").write_text(
        json.dumps(data, indent=2), encoding="utf-8"
    )

    verified = sum(1 for result in results if result.verified)
    lines = [
        "# AFL Finding Verification",
        "",
        f"Root: `{root}`",
        f"Generated: `{data['generated_at']}`",
        "",
        f"Findings: `{len(results)}` total, `{verified}` verified, `{len(results) - verified}` not verified.",
        "",
        "| ID | Bucket | Verified | Status | Path | Signature |",
        "|---:|---|---|---|---|---|",
    ]
    for result in results:
        path = rel(result.path, root).replace("|", "\\|")
        signature = result.signature.replace("\n", " ").replace("|", "\\|")[:240]
        lines.append(
            f"| {result.id} | {result.bucket} | {'yes' if result.verified else 'no'} | "
            f"{result.status} | `{path}` | {signature} |"
        )
    lines.append("")
    (report_dir / "verification-summary.md").write_text("\n".join(lines), encoding="utf-8")


def print_summary(root: Path, report_dir: Path, results: List[ReplayResult]) -> None:
    verified = sum(1 for result in results if result.verified)
    by_status: Dict[str, int] = {}
    for result in results:
        by_status[result.status] = by_status.get(result.status, 0) + 1

    print("\nAFL finding verification summary")
    print(f"  root:       {root}")
    print(f"  findings:   {len(results)} total, {verified} verified, {len(results) - verified} not verified")
    print(f"  report dir: {report_dir}")
    for status, count in sorted(by_status.items()):
        print(f"  {status}: {count}")

    print("\nFindings")
    for result in results:
        mark = "VERIFIED" if result.verified else "NOT VERIFIED"
        print(f"[{result.id:05d}] {mark} {result.status} {result.bucket} {rel(result.path, root)}")
        print(f"        {result.signature}")
    print(f"\nWrote {report_dir / 'verification-summary.md'}")
    print(f"Wrote {report_dir / 'verification-results.json'}")


def should_print_progress(index: int, total: int, interval: int) -> bool:
    return index == 1 or index == total or interval <= 1 or index % interval == 0


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Recursively replay AFL crash/hang artifacts and classify verified findings.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scripts/verify_afl_findings.py /home/me/fuzz/out/dcmtk-file-out --timeout 20
  python3 scripts/verify_afl_findings.py /home/me/fuzz/out --timeout 5 --max-findings 25
  python3 scripts/verify_afl_findings.py /home/me/fuzz/out/file --binary fuzz/build-llvm/bin/dcm2pnm --arg @@ --arg /tmp/out.pnm
  python3 scripts/verify_afl_findings.py /home/me/fuzz/out/custom --worker /path/to/asan_worker
""",
    )
    parser.add_argument("root", help="AFL output root to scan recursively.")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-artifact replay timeout in seconds. Default: 10")
    parser.add_argument("--binary", help="Replay binary to use when metadata does not provide one.")
    parser.add_argument("--worker", help="Sanitizer/SAND worker binary. Replaces the discovered native binary.")
    parser.add_argument("--arg", action="append", default=[], help="Replay argument. Repeat as needed; use @@ for the artifact path.")
    parser.add_argument("--cmd", help="Full replay command as one shell-style string. Use @@ for the artifact path.")
    parser.add_argument("--replay-cwd", help="Working directory for replay commands. Default: current directory.")
    parser.add_argument("--include-queue", action="store_true", help="Also replay queue inputs, useful for leak-class bugs.")
    parser.add_argument("--max-findings", type=int, help="Only replay the first N discovered artifacts. Useful for smoke tests.")
    parser.add_argument("--report-dir", help="Directory for JSON/Markdown report. Default: <root>/verification-<UTC timestamp>")
    parser.add_argument(
        "--save-logs",
        choices=("none", "verified", "all"),
        default="verified",
        help="Save replay output logs. Default: verified",
    )
    parser.add_argument("--no-dedupe", action="store_true", help="Replay duplicate SHA-256 inputs instead of reusing the first result.")
    parser.add_argument("--fail-on-unverified", action="store_true", help="Exit 1 if any finding is not verified. Default is report-only exit 0.")
    parser.add_argument("--quiet", action="store_true", help="Suppress live progress; only print the final summary.")
    parser.add_argument("--progress-interval", type=int, default=1, help="Print progress every N findings. Default: 1")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    root = Path(args.root).expanduser().resolve()
    if not root.exists():
        print(f"error: root does not exist: {root}", file=sys.stderr)
        return 2

    stamp = _dt.datetime.now(tz=_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report_dir = Path(args.report_dir).expanduser().resolve() if args.report_dir else root / f"verification-{stamp}"

    nodes = discover_nodes(root)
    if not nodes:
        print(f"error: no AFL nodes found under {root} (expected fuzzer_stats/cmdline/fuzzer_setup)", file=sys.stderr)
        return 1

    artifacts: List[Artifact] = []
    next_id = 1
    for node in nodes:
        for artifact in discover_artifacts(node, args.include_queue):
            artifacts.append(
                Artifact(
                    id=next_id,
                    path=artifact.path,
                    node=artifact.node,
                    bucket=artifact.bucket,
                    sha256=artifact.sha256,
                    size=artifact.size,
                )
            )
            next_id += 1
            if args.max_findings and len(artifacts) >= args.max_findings:
                break
        if args.max_findings and len(artifacts) >= args.max_findings:
            break

    if not artifacts:
        print(f"error: no crash/hang artifacts found under {root}", file=sys.stderr)
        return 1

    if args.progress_interval < 1:
        print("error: --progress-interval must be >= 1", file=sys.stderr)
        return 2

    if not args.quiet:
        print(f"Discovered {len(nodes)} AFL node(s) and {len(artifacts)} finding artifact(s) under {root}", flush=True)
        print(f"Reports will be written to {report_dir}", flush=True)

    node_by_path = {node.path: node for node in nodes}
    results: List[ReplayResult] = []
    by_execution: Dict[tuple, ReplayResult] = {}
    first_id_by_execution: Dict[tuple, int] = {}

    report_dir.mkdir(parents=True, exist_ok=True)
    total = len(artifacts)
    for index, artifact in enumerate(artifacts, start=1):
        node = node_by_path[artifact.node]
        command = resolve_command(node, args.binary, args.worker, args.arg, args.cmd)
        execution_key = (
            artifact.sha256, artifact.bucket, tuple(command or []), node.target_hash,
            str(Path(args.replay_cwd or '.').resolve()), args.timeout,
            tuple(sorted(merge_sanitizer_env().items())),
        )
        show_progress = not args.quiet and should_print_progress(index, total, args.progress_interval)
        if show_progress:
            print(
                f"[{index}/{total}] replaying {artifact.bucket} {rel(artifact.path, root)}",
                flush=True,
            )
        if not args.no_dedupe and execution_key in by_execution:
            cached = by_execution[execution_key]
            result = replay_artifact(
                artifact,
                command,
                args.timeout,
                args.replay_cwd,
                report_dir,
                args.save_logs,
                duplicate_of=first_id_by_execution[execution_key],
                cached=cached,
            )
        else:
            result = replay_artifact(
                artifact,
                command,
                args.timeout,
                args.replay_cwd,
                report_dir,
                args.save_logs,
            )
            by_execution[execution_key] = result
            first_id_by_execution[execution_key] = artifact.id
        results.append(result)
        if show_progress:
            marker = "VERIFIED" if result.verified else "NOT VERIFIED"
            signature = result.signature.replace("\n", " ")[:180]
            print(f"[{index}/{total}] {marker} {result.status}: {signature}", flush=True)

    write_reports(report_dir, root, nodes, results)
    print_summary(root, report_dir, results)

    if args.fail_on_unverified and any(not result.verified for result in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())