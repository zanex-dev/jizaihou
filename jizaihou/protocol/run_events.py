"""Bounded JRP run events backed by revisioned SQLite snapshots; no execution."""
from collections import deque
from copy import deepcopy
import os
import threading
import uuid


TERMINAL_STATES = frozenset({'finished', 'failed', 'cancelled', 'unknown'})
EVENT_KINDS = frozenset({'state_changed', 'decision_required', 'finished', 'resync_required'})


def process_identity(pid):
    from jizaihou.signal.sources import _NativePidProbe

    probe = _NativePidProbe(pid)
    try:
        return probe.creation_time() if probe.sample(0).alive else None
    except (OSError, ValueError, IndexError):
        return None
    finally:
        probe.close()


_OWNER_CREATED = ...  # Probe once on first create; cached readers never sample.


class RunEventBridge:
    def __init__(self, storage, *, event_limit=128, readonly=False, recover_on_init=True):
        if type(event_limit) is not int or event_limit < 1:
            raise ValueError('event_limit must be a positive integer')
        self.storage = storage
        self.readonly = readonly
        self.epoch = uuid.uuid4().hex
        self.changed = threading.Condition(threading.RLock())
        self._events = deque(maxlen=event_limit)
        self._seq = 0
        self._secrets = set()
        self._runs = {r['run_id']: r for r in storage.list_runs()}
        if readonly or not recover_on_init:
            return
        for run_id, snap in tuple(self._runs.items()):
            if snap['state'] not in TERMINAL_STATES:
                owner_pid = snap.get('owner_pid')
                if owner_pid is not None and owner_pid != os.getpid():
                    owner_created = process_identity(owner_pid)
                    if owner_created is not None and owner_created == snap.get('owner_created'):
                        continue
                birth = process_identity(snap['pid']) if snap.get('pid') else None
                confirmed = birth is not None and birth == snap.get('process_created')
                self.update(run_id, state='unknown', pending=None,
                            waiting_reason='owner restarted; outcome unknown',
                            needs_user='接管并核实结果；禁止自动重跑',
                            process_confirmed=confirmed)

    def protect_secret(self, secret):
        if secret:
            self._secrets.add(secret)

    def clean_text(self, text):
        from jizaihou.signal.sanitizer import SignalSanitizer

        return SignalSanitizer(extra_secrets=self._secrets, strip_ansi=True).sanitize_text(text).replace('\ufffd', '?')

    def create(self, run_id, *, target_id, cwd):
        global _OWNER_CREATED
        if self.readonly:
            raise PermissionError('run bridge is readonly')
        if not all(isinstance(v, str) and v.strip() for v in (run_id, target_id)):
            raise ValueError('run_id and target_id must be non-empty strings')
        with self.changed:
            if run_id in self._runs:
                raise ValueError('run_id already exists')
            if _OWNER_CREATED is ...:
                _OWNER_CREATED = process_identity(os.getpid())
            snap = dict(run_id=run_id, target_id=target_id, cwd=str(cwd), stage='implementation',
                        attempt=1, state='starting', revision=0, pending=None, result=None,
                        result_revision=None, last_response=None, pid=None, process_created=None,
                        owner_pid=os.getpid(), owner_created=_OWNER_CREATED,
                        log_tail='', log_path=None, signal_phase='', signal_sketch='', progress='已登记', waiting_reason='',
                        last_action='等待启动实现', needs_user='无需操作')
            if not self._commit(snap, None):
                raise ValueError('run_id already exists')
            return self.snapshot(run_id)

    def _commit(self, snap, previous, *, kind='state_changed', handoff_revision=None):
        snap['revision'] = (previous or 0) + 1
        snap['cursor'] = dict(epoch=self.epoch, seq=self._seq + 1)
        if not self.storage.save_run(snap, expected_revision=previous, handoff_revision=handoff_revision):
            return False
        self._seq += 1
        self._runs[snap['run_id']] = snap
        self._events.append(dict(kind=kind, run_id=snap['run_id'], stage=snap['stage'],
                                 attempt=snap['attempt'], revision=snap['revision'],
                                 state=snap['state'], cursor=dict(snap['cursor'])))
        self.changed.notify_all()
        return True

    def update(self, run_id, *, kind='state_changed', **fields):
        if self.readonly:
            raise PermissionError('run bridge is readonly')
        if kind not in EVENT_KINDS - {'resync_required'}:
            raise ValueError('invalid event kind')
        if fields.keys() & {'run_id', 'target_id', 'cwd', 'revision', 'cursor', 'attempt'}:
            raise ValueError('run identity is immutable')
        with self.changed:
            snap = deepcopy(self._runs[run_id])
            if snap['state'] in TERMINAL_STATES:
                raise ValueError('terminal run cannot be revived')
            snap.update(fields)
            for key in ('progress', 'waiting_reason', 'last_action', 'needs_user', 'log_tail', 'signal_sketch'):
                snap[key] = self.clean_text(snap.get(key, ''))
            snap['signal_sketch'] = snap['signal_sketch'].encode('utf-8')[:512].decode('utf-8', errors='ignore')
            snap['log_tail'] = snap['log_tail'].encode('utf-8')[-8192:].decode('utf-8', errors='ignore')
            if not self._commit(snap, snap['revision'], kind=kind):
                raise RuntimeError('run revision changed by another owner')
            return self.snapshot(run_id)

    def reserve_review(self, run_id, result_revision):
        if self.readonly:
            raise PermissionError('run bridge is readonly')
        with self.changed:
            snap = deepcopy(self._runs[run_id])
            if (type(result_revision) is not int or snap['state'] != 'implementation_done'
                    or snap['revision'] != result_revision):
                return False
            snap.update(stage='review', state='review_starting', result_revision=result_revision,
                        pid=None, process_created=None, last_action='已事务登记评审交棒',
                        waiting_reason='评审进程启动中')
            return self._commit(snap, result_revision, handoff_revision=result_revision)

    def require_decision(self, run_id, *, choices, prompt):
        if self.readonly:
            raise PermissionError('run bridge is readonly')
        if (not isinstance(choices, (tuple, list)) or not choices or
                any(not isinstance(c, str) or not c.strip() for c in choices) or len(set(choices)) != len(choices)):
            raise ValueError('choices must be distinct non-empty strings')
        return self.update(run_id, kind='decision_required', state='waiting',
                           pending=dict(decision_id=uuid.uuid4().hex, choices=list(choices),
                                        prompt=self.clean_text(prompt)),
                           waiting_reason='等待明确选择', needs_user=' / '.join(choices))

    def respond(self, run_id, decision_id, expected_revision, answer):
        if self.readonly:
            raise PermissionError('run bridge is readonly')
        if (not isinstance(run_id, str) or not isinstance(decision_id, str)
                or type(expected_revision) is not int or expected_revision < 1 or not isinstance(answer, str)):
            return {'status': 'rejected'}
        with self.changed:
            snap = self.storage.get_run(run_id)
            if snap is None:
                return {'status': 'rejected'}
            response = dict(decision_id=decision_id, expected_revision=expected_revision, answer=answer)
            if snap['last_response'] == response:
                return {'status': 'already_applied', 'revision': snap['revision']}
            pending = snap['pending']
            if (snap['state'] != 'waiting' or pending is None or pending['decision_id'] != decision_id
                    or expected_revision != snap['revision']):
                return {'status': 'stale', 'revision': snap['revision']}
            if answer not in pending['choices']:
                return {'status': 'rejected'}
            previous = snap['revision']
            snap.update(state='finished', pending=None, last_response=response,
                        waiting_reason='', needs_user='无需操作', last_action=self.clean_text('已记录用户选择：' + answer))
            if not self._commit(snap, previous, kind='finished'):
                return {'status': 'stale', 'revision': self.storage.get_run(run_id)['revision']}
            return {'status': 'applied', 'revision': snap['revision']}

    def snapshot(self, run_id):
        if not isinstance(run_id, str):
            raise ValueError('run_id must be a string')
        with self.changed:
            snap = self.storage.get_run(run_id)
            if snap is None:
                raise KeyError(run_id)
            snap['cursor'] = dict(epoch=self.epoch, seq=self._seq)
            return snap

    def events_after(self, run_id, after):
        with self.changed:
            snap = self.snapshot(run_id)
            if after is None:
                return []
            if (not isinstance(after, dict) or set(after) != {'epoch', 'seq'}
                    or not isinstance(after['epoch'], str) or type(after['seq']) is not int or after['seq'] < 0):
                raise ValueError('after requires epoch and non-negative integer seq')
            resync = (after['epoch'] != self.epoch or after['seq'] > self._seq
                      or (self._events and after['seq'] < self._events[0]['cursor']['seq'] - 1))
            latest = next((e['revision'] for e in reversed(self._events) if e['run_id'] == run_id),
                          self._runs.get(run_id, {}).get('revision'))
            if latest != snap['revision']:
                self._seq += 1
                snap['cursor'] = dict(epoch=self.epoch, seq=self._seq)
                self._events.append(dict(kind='resync_required', run_id=run_id, stage=snap['stage'],
                                         attempt=snap['attempt'], revision=snap['revision'], state=snap['state'],
                                         cursor=snap['cursor']))
            if resync:
                return [dict(kind='resync_required', run_id=run_id, stage=snap['stage'],
                             attempt=snap['attempt'], revision=snap['revision'], cursor=snap['cursor'])]
            return deepcopy([e for e in self._events if e['run_id'] == run_id and e['cursor']['seq'] > after['seq']])


def render_run_card(snapshot):
    phase = snapshot.get('signal_phase') if snapshot['state'] in ('running', 'waiting', 'cancelling') else ''
    values = (snapshot['stage'] + ' / ' + snapshot['state'], snapshot.get('progress'),
              (snapshot.get('waiting_reason') or '无') + (f' [{phase}]' if phase else ''), snapshot.get('last_action'), snapshot.get('needs_user'))
    return '\n'.join(label + '：' + ' '.join(str(value or '无').split()) for label, value in zip(
        ('当前阶段', '最近进展', '等待原因', '最近动作', '需要你做'), values))
