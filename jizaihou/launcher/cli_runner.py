"""Fixed controlled CLI pair with one process observer and transactional handoff."""
from pathlib import Path, PureWindowsPath
from collections import deque
from dataclasses import dataclass, fields
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import uuid

from jizaihou.protocol.run_events import TERMINAL_STATES, process_identity


@dataclass(frozen=True)
class ControlledRunProfile:
    name: str
    impl_argv: tuple[str, ...]
    review_argv: tuple[str, ...]
    env_allowlist: tuple[str, ...] = ()
    review_choices: tuple[str, ...] = ('accept', 'reject')
    timeout_sec: float | None = None

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError('name must be a non-empty string')
        for name in ('impl_argv', 'review_argv', 'env_allowlist', 'review_choices'):
            value = getattr(self, name)
            if (not isinstance(value, tuple) or (not value and name != 'env_allowlist')
                    or any(not isinstance(v, str) or not v.strip() or '\0' in v for v in value)):
                raise ValueError(name + ' must be a tuple of non-empty strings')
        if len(set(self.review_choices)) != len(self.review_choices):
            raise ValueError('review_choices must be distinct')
        if any(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', v) is None for v in self.env_allowlist):
            raise ValueError('invalid environment variable name')
        if self.timeout_sec is not None and (type(self.timeout_sec) not in (int, float)
                or not math.isfinite(self.timeout_sec) or self.timeout_sec <= 0):
            raise ValueError('timeout_sec must be finite and positive')
        object.__setattr__(self, 'env_allowlist', tuple(v for v in self.env_allowlist
                           if not re.search(r'TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL|AUTH', v, re.I)))


def load_run_profile(path: str | Path) -> ControlledRunProfile:
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.keys() - {f.name for f in fields(ControlledRunProfile)}:
        raise ValueError('invalid profile fields')
    for name in ('impl_argv', 'review_argv', 'env_allowlist', 'review_choices'):
        if name in data:
            if not isinstance(data[name], list):
                raise ValueError(name + ' must be a JSON array')
            data[name] = tuple(data[name])
    if not {'name', 'impl_argv', 'review_argv'} <= data.keys():
        raise ValueError('missing profile fields')
    return ControlledRunProfile(**data)


class ControlledCliRunner:
    def __init__(self, bridge):
        self.bridge = bridge
        self._jobs = {}
        self._lock = threading.RLock()
        self._closed = False

    def start_demo(self, cwd, *, run_id=None):
        """Create only inside a new/empty directory; never overwrite a user's repo."""
        rid = run_id or uuid.uuid4().hex
        if not isinstance(rid, str) or re.fullmatch(r'[A-Za-z0-9_-]{1,128}', rid) is None:
            raise ValueError('run_id must contain only letters, digits, underscores and hyphens')
        cwd = Path(cwd).resolve()
        with self._lock:
            if self._closed:
                raise RuntimeError('runner is closed')
            if cwd.exists() and any(cwd.iterdir()):
                raise ValueError('controlled demo requires an empty directory')
            cwd.mkdir(parents=True, exist_ok=True)
            for args in (['init', '-q'], ['config', 'core.autocrlf', 'false']):
                subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True, timeout=10)
            (cwd / 'answer.txt').write_text('pending\n', encoding='utf-8')
            subprocess.run(['git', 'add', 'answer.txt'], cwd=cwd, check=True, capture_output=True, timeout=10)
            subprocess.run(['git', '-c', 'user.name=Controlled Demo', '-c', 'user.email=demo@example.invalid',
                            '-c', 'commit.gpgsign=false', 'commit', '-qm', 'controlled baseline'],
                           cwd=cwd, check=True, capture_output=True, timeout=10)
            self.bridge.create(rid, target_id=rid, cwd=str(cwd))
            self._launch(rid, 'implementation', cwd)
            return rid

    def start_profile(self, cwd, profile: ControlledRunProfile, *, run_id=None, frozen_root=None) -> str:
        if not isinstance(profile, ControlledRunProfile):
            raise ValueError('profile must be a ControlledRunProfile')
        rid = run_id if run_id is not None else uuid.uuid4().hex
        if not isinstance(rid, str) or re.fullmatch(r'[A-Za-z0-9_-]{1,128}', rid) is None:
            raise ValueError('invalid run_id')
        cwd = Path(cwd).resolve()
        with self._lock:
            if self._closed:
                raise RuntimeError('runner is closed')
            try:
                inside = subprocess.check_output(['git', 'rev-parse', '--is-inside-work-tree'], cwd=cwd, stderr=subprocess.PIPE, timeout=10)
                if inside.strip() != b'true':
                    raise ValueError('cwd must be a Git working tree')
                base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=cwd, timeout=10).decode().strip()
                gitdir = Path(subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=cwd, timeout=10).decode().strip()).resolve()
                root = Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], cwd=cwd, timeout=10).decode().strip()).resolve()
            except (OSError, subprocess.CalledProcessError) as exc:
                raise ValueError('cwd must be an existing Git repository with HEAD') from exc
            frozen = ((Path(frozen_root).resolve() if frozen_root is not None else gitdir/'jizai-review') / rid).resolve()
            if frozen.exists() or (frozen.is_relative_to(root) and not frozen.is_relative_to(gitdir)):
                raise ValueError('frozen directory must be new and outside the working tree')
            self.bridge.create(rid, target_id=rid, cwd=str(cwd))
            self._launch(rid, 'implementation', cwd, profile=profile, frozen=frozen, base=base)
            return rid

    def _launch(self, run_id, stage, cwd, *, profile=None, frozen=None, base=None):
        # argv, permissions and executable are host-owned; no request/log content
        # can add flags, commands, stdin answers or change the target binding.
        argv = [sys.executable, '-I', '-B', str(Path(__file__).with_name('cli_demo_target.py')), stage]
        env = {k: v for k, v in os.environ.items() if k.upper() in {'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP'}}
        if profile is not None:
            argv = profile.impl_argv if stage == 'implementation' else profile.review_argv
            if stage == 'implementation':
                env.update({k: v for k, v in os.environ.items() if k.upper() in {n.upper() for n in profile.env_allowlist}})
            else:
                result = self.bridge.snapshot(run_id)['result']
                env.update(JIZAI_FROZEN_DIR=str(cwd), JIZAI_RUN_ID=run_id,
                           JIZAI_BASE_COMMIT=result['base_commit'], JIZAI_HEAD_COMMIT=result['commit_sha'])
        try:
            proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
        except OSError as exc:
            self.bridge.update(run_id, state='unknown', waiting_reason=type(exc).__name__ + ': launch failed',
                               needs_user='核实是否已启动；禁止自动重拉')
            return
        self.bridge.update(run_id, state='running', pid=proc.pid,
                           process_created=process_identity(proc.pid), waiting_reason='',
                           signal_phase='', signal_sketch='', exit_code=None, stop_reason=None,
                           last_action='运行实现' if stage == 'implementation' else '只读评审冻结输入')
        job = dict(process=proc, cancel=threading.Event(), thread=None, profile=profile,
                   frozen=frozen, base=base, started=time.monotonic())
        thread = threading.Thread(target=self._observe, args=(run_id, stage, job), daemon=True,
                                  name=f'cli:{run_id}:{stage}')
        job['thread'] = thread
        self._jobs[run_id] = job
        thread.start()

    def _observe(self, run_id, stage, job):
        from dataclasses import replace
        from types import SimpleNamespace
        from jizaihou.signal.detector import JointSignalDetector
        from jizaihou.signal.schema import LogLineEvent, ProcessPulseSample
        from jizaihou.signal.sources import _NativePidProbe, observed_process_signal

        proc = job['process']
        profile = job['profile']
        signal = JointSignalDetector().open(
            SimpleNamespace(log_format='plain', long_lived=False),
            window_size=128,
            quiet_ms=5000 if profile is not None else 800,
        )
        increments = deque(maxlen=256)
        tails = {'stdout': b'', 'stderr': b''}
        tail_lock = threading.Lock()
        read_errors = []

        def drain(name, stream):
            pending = b''
            try:
                while chunk := stream.read1(4096):
                    with tail_lock:
                        tails[name] = (tails[name] + chunk)[-4096:]
                        parts = (pending + chunk).split(b'\n')
                        increments.extend((name, line) for line in parts[:-1])
                        pending = parts[-1][-8192:]
            except OSError as exc:
                with tail_lock:
                    read_errors.append(type(exc).__name__)
            finally:
                with tail_lock:
                    if pending:
                        increments.append((name, pending))
                stream.close()

        readers = [threading.Thread(target=drain, args=(name, getattr(proc, name)), daemon=True)
                   for name in tails]
        for reader in readers:
            reader.start()
        previous = None
        probe = None
        try:
            try:
                probe = _NativePidProbe(proc.pid)
            except (OSError, ValueError, IndexError):
                probe = None
            while True:
                code = proc.poll()  # sole owner of process sampling and event publication
                if code is not None:
                    for reader in readers:
                        reader.join(timeout=1)
                with tail_lock:
                    raw = b'\n'.join(tails.values())
                    lines = list(increments)
                    increments.clear()
                ts = int((time.monotonic() - job['started']) * 1000)
                for name, chunk in lines:
                    for line in chunk.decode('utf-8', errors='ignore').splitlines():
                        signal.feed(LogLineEvent(ts, name, self.bridge.clean_text(line)))
                # Unknown counters are transient observer input, never fabricated idle measurements.
                sample = ProcessPulseSample(ts, proc.pid, code is None, None, None, None, None, exit_code=code)
                if probe is not None and code is None:
                    try:
                        sample = replace(probe.sample(ts), ts_ms=ts, alive=True, child_count=None, exit_code=None)
                        if 'io' in probe.capability_status().get('reason', ''):
                            sample = replace(sample, io_read_bytes=None, io_write_bytes=None)
                    except (OSError, ValueError, IndexError):
                        sample = ProcessPulseSample(ts, proc.pid, True, None, None, None, None)
                signal.feed(sample)
                prediction = signal.snapshot(ts)
                if code is not None:
                    break
                if raw != previous or prediction.final_phase != self.bridge.snapshot(run_id)['signal_phase']:
                    self.bridge.update(run_id, log_tail=raw.decode('utf-8', errors='ignore'),
                                       progress=stage + ': 收到输出', signal_phase=prediction.final_phase.value,
                                       signal_sketch=prediction.cold_start_sketch)
                    previous = raw
                if (profile is not None and profile.timeout_sec is not None
                        and not job['cancel'].is_set() and ts >= profile.timeout_sec * 1000):
                    self.cancel(run_id, timed_out=True)
                time.sleep(.02)
            with tail_lock:
                raw = b'\n'.join(tails.values())
            incomplete = any(reader.is_alive() for reader in readers) or bool(read_errors)
            phase, _, sketch = observed_process_signal(
                prediction, sample, error_pending=getattr(signal.phase, 'crash', True))
            stopped = job['cancel'].is_set()
            self.bridge.update(run_id, log_tail=raw.decode('utf-8', errors='ignore'),
                               exit_code=code, stop_reason=job.get('stop_reason'),
                               signal_phase='' if incomplete or stopped else phase.value,
                               signal_sketch='' if incomplete or stopped else sketch,
                               progress=f'{stage}: exit={code}', pid=None, process_created=None)
            if incomplete:
                self.bridge.update(run_id, state='unknown', waiting_reason='output drain incomplete',
                                   needs_user='核查子进程与日志')
            elif job['cancel'].is_set():
                self.bridge.update(run_id, kind='finished', state='cancelled', pending=None,
                                   waiting_reason='', needs_user='无需操作', signal_phase='', signal_sketch='',
                                   last_action='运行超时，已确认退出' if job.get('stop_reason') == 'timeout'
                                   else '已取消，进程已确认退出')
            elif code != 0:
                self.bridge.update(run_id, kind='finished', state='failed', waiting_reason='非零退出码',
                                   needs_user='检查日志并接管')
            elif stage == 'implementation':
                cwd = Path(self.bridge.snapshot(run_id)['cwd'])
                if profile:
                    cwd = Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], cwd=cwd, timeout=10).decode().strip())
                commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=cwd, timeout=10).decode().strip()
                diff = subprocess.check_output(['git', 'diff', '--binary', job['base'] if profile else 'HEAD', *([] if profile else ['--', 'answer.txt'])], cwd=cwd, timeout=10)
                result = dict(commit_sha=commit, patch_sha256=hashlib.sha256(diff).hexdigest())
                frozen = job['frozen'] if profile else cwd / '.git' / 'jizai-review'
                frozen.mkdir(parents=True)
                (frozen / 'change.patch').write_bytes(diff)
                if profile:
                    status = subprocess.check_output(['git', 'status', '--porcelain=v1'], cwd=cwd, timeout=10)
                    changed = subprocess.check_output(['git', 'diff', '--name-only', '-z', job['base']], cwd=cwd, timeout=10)
                    untracked = subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '-z'], cwd=cwd, timeout=10)
                    result.update(base_commit=job['base'], status_sha256=hashlib.sha256(status).hexdigest(),
                                  changed_files=changed.decode('utf-8').split('\0')[:-1],
                                  untracked_files=untracked.decode('utf-8').split('\0')[:-1], frozen_dir=str(frozen))
                    (frozen / 'status.txt').write_bytes(status)
                    result['untracked_sha256'] = {}
                    (frozen / 'untracked').mkdir()
                    for name in result['untracked_files']:
                        rel = Path(name)
                        source = cwd / rel
                        if (rel.is_absolute() or PureWindowsPath(name).drive or '..' in PureWindowsPath(name).parts
                                or any((cwd / p).is_symlink() for p in (rel, *rel.parents))
                                or not source.resolve().is_relative_to(cwd.resolve()) or not source.is_file()):
                            raise ValueError('unsafe untracked path: ' + name)
                        artifact = source.read_bytes()
                        dest = frozen / 'untracked' / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(artifact)
                        result['untracked_sha256'][name] = hashlib.sha256(artifact).hexdigest()
                else:
                    artifact = (cwd / 'answer.txt').read_bytes()
                    result['artifact_sha256'] = hashlib.sha256(artifact).hexdigest()
                    (frozen / 'answer.txt').write_bytes(artifact)
                (frozen / 'snapshot.json').write_text(json.dumps(result), encoding='utf-8')
                if profile:
                    for path in sorted(frozen.rglob('*'), key=lambda p: len(p.parts), reverse=True):
                        path.chmod(0o555 if path.is_dir() else 0o444)
                    frozen.chmod(0o555)
                with self._lock:
                    if job['cancel'].is_set() or self._closed:
                        self.bridge.update(run_id, kind='finished', state='cancelled', needs_user='无需操作')
                    else:
                        snap = self.bridge.update(run_id, state='implementation_done', result=result,
                                                  last_action='实现结果已冻结')
                        self.start_review(run_id, snap['revision'], profile=profile)
            else:
                with self._lock:
                    if job['cancel'].is_set():
                        self.bridge.update(run_id, kind='finished', state='cancelled', needs_user='无需操作')
                    else:
                        self.bridge.update(run_id, result={**self.bridge.snapshot(run_id)['result'], 'review_exit_code': code})
                        self.bridge.require_decision(run_id, choices=profile.review_choices if profile else ('accept', 'reject'),
                                                     prompt='只读评审通过，是否接受本次结果？')
        except Exception as exc:
            # This owner must expose failure; neither restart nor guessed success is safe.
            alive = proc.poll() is None
            self.bridge.update(run_id, state='unknown', waiting_reason=type(exc).__name__ + ': observation failed',
                               pid=proc.pid if alive else None,
                               process_created=process_identity(proc.pid) if alive else None,
                               needs_user='核查进程与冻结结果后接管')
        finally:
            if probe is not None:
                probe.close()
            with self._lock:
                if self._jobs.get(run_id) is job and proc.poll() is not None:
                    del self._jobs[run_id]

    def start_review(self, run_id, result_revision, *, profile=None):
        with self._lock:
            if self._closed or not self.bridge.reserve_review(run_id, result_revision):
                return False
            snap = self.bridge.snapshot(run_id)
            cwd = Path(snap['result']['frozen_dir']) if profile else Path(snap['cwd']) / '.git' / 'jizai-review'
            self._launch(run_id, 'review', cwd, profile=profile)
            return True

    def cancel(self, run_id, *, timed_out=False):
        with self._lock:
            snap = self.bridge.snapshot(run_id)
            job = self._jobs.get(run_id)
            unknown = snap['state'] == 'unknown'
            if snap['state'] in TERMINAL_STATES and not (unknown and job is not None and job['process'].poll() is None):
                return snap['state']
            if job is None:
                # A recovered/unowned PID is never killed by numeric PID alone.
                return self.bridge.update(run_id, state='cancelled' if snap['pid'] is None else 'unknown',
                                          pending=None, needs_user='核查未托管进程' if snap['pid'] else '无需操作')['state']
            job.setdefault('stop_reason', 'timeout' if timed_out else 'cancel')
            job['cancel'].set()
            if not unknown:
                self.bridge.update(run_id, state='cancelling', pending=None, waiting_reason='等待确认进程退出',
                                   stop_reason=job['stop_reason'], signal_phase='', signal_sketch='',
                                   needs_user='若持续未退出，请接管')
        try:
            job['process'].terminate()
            if unknown:
                job['process'].wait(timeout=.2)
        except (OSError, subprocess.TimeoutExpired):
            return 'unknown' if unknown else 'cancelling'
        if unknown:
            with self._lock:
                if self._jobs.get(run_id) is job and job['process'].poll() is not None:
                    del self._jobs[run_id]
        return 'unknown' if unknown else 'cancelling'

    def close(self):
        with self._lock:
            self._closed = True
            jobs = list(self._jobs.items())
        for run_id, job in jobs:
            self.cancel(run_id)
            job['thread'].join(timeout=0.2)
        return {run_id: self.bridge.snapshot(run_id)['state'] for run_id, _ in jobs}


def _follow_watch(args, snap, next_event, snapshot, *, show_initial=True, terminal_event=None):
    import shlex
    from jizaihou.protocol.run_events import render_run_card

    while True:
        if show_initial and snap['state'] in TERMINAL_STATES | {'waiting'}:
            print(render_run_card(snap), flush=True)
            if snap['pending']:
                print(shlex.join(['jizai', 'run', 'respond', '--endpoint', args.endpoint, '--run-id', args.run_id,
                      '--decision-id', snap['pending']['decision_id'], '--expected-revision', str(snap['revision']),
                      '--answer', snap['pending']['choices'][0]]), flush=True)
            if snap['state'] in TERMINAL_STATES:
                return 0 if snap['state'] == 'finished' else 1
        show_initial = True
        event = next_event()
        if event is None:
            return 1
        if args.as_json:
            print(json.dumps(event, ensure_ascii=False), flush=True)
        if terminal_event and event.get('state') not in TERMINAL_STATES and 'snapshot' not in event:
            show_initial = False
            continue
        try:
            snap = event.get('snapshot') or snapshot()
        except OSError:
            if event.get('state') not in TERMINAL_STATES:
                if terminal_event:
                    # The source closed after delivering a complete tail. Consume
                    # it in order before deciding the outcome of this job.
                    show_initial = False
                    continue
                raise
            snap = {**snap, **{k: event[k] for k in ('stage', 'state', 'revision', 'cursor') if k in event}, 'pending': None}


def _held_watch(args, engine, token, after):
    from contextlib import ExitStack
    from jizaihou.connections import ConnectionManager, ConnectionOwner
    from jizaihou.core.kernel import JizaiKernel
    from jizaihou.protocol.jrp import JrpProtocolError
    from jizaihou.protocol.jrp_subscription import JrpRunSubscription

    if not 0 < args.hold_s <= 2**31 - 1:
        raise ValueError('--hold-s must be a positive number of seconds')
    with ExitStack() as stack:
        if engine is None:
            kernel = stack.enter_context(JizaiKernel(home=args.home, db_path=":memory:"))
            manager = ConnectionManager(kernel)
            stack.callback(manager.close)
        else:
            manager = engine.connections
        if not manager.available:
            print('run watch --hold-s requires connection_keepalive', file=sys.stderr)
            return 2
        owner = ConnectionOwner()
        try:
            stream = JrpRunSubscription(args.endpoint, args.run_id, after=after, auth_token=token)
            stack.callback(stream.close)
            if not stream.complete_on_open:
                manager.attach(owner, stream, hold_s=args.hold_s)
                stack.callback(manager.release, owner)
            result = _follow_watch(args, stream.initial, stream.next_event, stream.snapshot,
                                   show_initial=stream.show_initial, terminal_event=stream.terminal_event)
        except (OSError, JrpProtocolError, LookupError):
            print('JRP subscription unavailable', file=sys.stderr)
            return 1
        if result and not stream.complete_on_open and not stream.terminal_event and not stream.poll_open():
            print('JRP subscription ended:', manager.status(owner)['reason'] or 'disconnected', file=sys.stderr)
        return result


def run_cli(args, *, engine=None):
    from jizaihou.core.storage import JizaiSQLiteHub, resolve_jizai_home
    from jizaihou.protocol.jrp import JrpLoopbackClient, JrpSlotServer
    from jizaihou.protocol.run_events import RunEventBridge, render_run_card
    from jizaihou.state.live_slot import LiveStateSlot

    home = resolve_jizai_home(args.home)
    token = os.environ.get('JIZAIHOU_JRP_TOKEN')
    if args.run_cmd in ('card', 'snapshot'):
        import sqlite3

        # No engine, bridge recovery, sampling, schema writes or process probes.
        conn = sqlite3.connect((home / 'jizaihou.db').as_uri() + '?mode=ro', uri=True)
        try:
            row = conn.execute('SELECT snapshot_json FROM cli_runs WHERE run_id=?', (args.run_id,)).fetchone() if args.run_id else conn.execute(
                'SELECT snapshot_json FROM cli_runs ORDER BY rowid DESC LIMIT 1').fetchone()
            if row is None:
                raise ValueError('run not found')
            snap = json.loads(row[0])
            print(render_run_card(snap) if args.run_cmd == 'card' else json.dumps(snap, ensure_ascii=False))
        finally:
            conn.close()
        return 0
    client = JrpLoopbackClient(timeout=2)
    if args.run_cmd == 'watch':
        if (args.after_epoch is None) != (args.after_seq is None):
            raise ValueError('after-epoch and after-seq must be supplied together')
        after = dict(epoch=args.after_epoch, seq=args.after_seq) if args.after_epoch is not None else None
        if args.hold_s is not None:
            return _held_watch(args, engine, token, after)
        def snapshot():
            return client.run_snapshot(args.endpoint, args.run_id, auth_token=token)
        snap = snapshot()
        if after is None and snap['state'] in TERMINAL_STATES:
            print(render_run_card(snap))
            return 0 if snap['state'] == 'finished' else 1
        events = client.iter_run_events(args.endpoint, args.run_id, after=after or snap['cursor'], auth_token=token)
        try:
            return _follow_watch(args, snap, lambda: next(events, None), snapshot)
        finally:
            events.close()
    if args.run_cmd == 'respond':
        result = client.call(args.endpoint, 'jrp.respond', dict(run_id=args.run_id,
                             decision_id=args.decision_id, expected_revision=args.expected_revision,
                             answer=args.answer), auth_token=token)
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result['status'] in ('applied', 'already_applied') else 1
    import secrets

    if not math.isfinite(args.wait_sec) or args.wait_sec <= 0:
        raise ValueError('wait-sec must be finite and positive')
    token = token or secrets.token_urlsafe(32)
    with JizaiSQLiteHub(home=home) as hub:
        bridge = RunEventBridge(hub)
        runner = ControlledCliRunner(bridge)
        server = JrpSlotServer(LiveStateSlot('controlled-cli', {}), access_mode='inspect_only',
                              auth_token=token, auto_announce=False, event_bridge=bridge)
        with server:
            rid = args.run_id or uuid.uuid4().hex
            try:
                if args.run_cmd == 'exec':
                    profile = load_run_profile(args.profile_file)
                    if args.answer is not None and args.answer not in profile.review_choices:
                        raise ValueError('answer must be one of profile.review_choices')
                    runner.start_profile(args.cwd, profile, run_id=rid)
                else:
                    runner.start_demo(home / 'runs' / rid, run_id=rid)
                print(json.dumps({'run_id': rid, 'endpoint': server.endpoint}, ensure_ascii=False), flush=True)
                deadline = time.monotonic() + args.wait_sec
                while time.monotonic() < deadline:
                    snap = bridge.snapshot(rid)
                    if snap['state'] == 'waiting' and args.answer:
                        client.call(server.endpoint, 'jrp.respond', dict(run_id=rid,
                                    decision_id=snap['pending']['decision_id'], expected_revision=snap['revision'],
                                    answer=args.answer), auth_token=token)
                        continue
                    if snap['state'] in TERMINAL_STATES:
                        break
                    time.sleep(.02)
                print(render_run_card(bridge.snapshot(rid)))
                return 0 if bridge.snapshot(rid)['state'] == 'finished' else 1
            finally:
                runner.close()
