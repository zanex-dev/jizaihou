"""进程体征与末条日志联立：CPU 窗口、静默滞回与交互让渡。"""

from collections import deque
import json
import re

from .schema import SignalPhase


_PROMPT_LITERALS = ('请输入', '是否继续', '是否确认', '确认吗', '按回车', '按任意键',
                    '请选择', '请确认', '按方向键', '是否允许', '是否批准',
                    '密码:', '密码：', '输入验证码', '（是/否）', '[y/n]', '(y/n)',
                    'press enter', 'press any key', 'use arrow keys',
                    'select an option', 'choose an option')
_PROMPT = re.compile(r'input\s+required|(?:enter|type|provide)\b.{0,60}(?:password|input|name|value)|'
                     r'^(?:enter|type|provide)\b.{0,80}[:：]$|'
                     r'password\s*:|(?:confirm|continue|proceed)\b.{0,30}(?:\?|\[y/n\])|'
                     r'(?:allow|approve)\b.{0,30}\?|do\s+you\s+want\s+to\b.{0,50}\?|'
                     r'^(?:>>>|\(pdb\)|in\s+\[\d+\]:)$|'
                     + '|'.join(re.escape(word) for word in _PROMPT_LITERALS), re.I)
_PROMPT_HINTS = ('input', 'password', 'enter', 'type', 'provide', 'confirm', 'continue',
                 'proceed', 'allow', 'approve', 'want to', 'press ', 'arrow keys', 'option',
                 '>>>', '(pdb)', 'in [', '输入', '是否', '确认吗', '请选择', '请确认',
                 '按回车', '按任意键', '按方向键', '密码', '（是/否）', 'y/n')
_LEVEL_NAMES = ('TRACE', 'DEBUG', 'INFO', 'NOTICE', 'WARN', 'WARNING', 'ERROR', 'FATAL', 'CRITICAL')
_LEVEL = re.compile(r'(?:^|\s|\[|\|)(?:\x1b\[[\d;]*m)*(' + '|'.join(_LEVEL_NAMES)
                    + r')(?=$|[\]\s,:|\x1b])', re.I)
_HEADER = re.compile(r'(?<!\S)\[?(?:\d{2,4}[-/.]\d{1,2}[-/.]\d{1,2}[T -]\d|'
                     r'\d{2}[-.]\d{2}\s+\d{2}:|\w{3}\s+(?:\w{3}\s+)?\d{1,2}\s+\d{2}:|'
                     r'\d{6}\s+\d{6}\b|\d{8}-\d{1,2}:|\d{10}\b)')
_FAILURE = re.compile(r'^(?:Traceback\b|Unhandled exception\b|fatal error\b|segmentation fault\b|'
                      r'(?:[\w.]+(?:Error|Exception)|Exception)\s*:|File "[^"\n]+",\s*line\s+\d+|'
                      r'at\s+\S+(?:\([^)\n]*\)|:\d+)|\.\.\.\s+\d+\s+more\b|stack frame \(folded\)$)', re.I)


class JointPhaseRule:
    def __init__(self, long_lived=False, window_ms=300, quiet_ms=800, *,
                 crash_window_ms=3000, crash_recovery_lines=3):
        if type(quiet_ms) is not int or quiet_ms <= 0:
            raise ValueError('quiet_ms 须为正整数')
        if type(crash_window_ms) is not int or crash_window_ms < 0:
            raise ValueError('crash_window_ms 须为非负整数')
        if type(crash_recovery_lines) is not int or crash_recovery_lines < 1:
            raise ValueError('crash_recovery_lines 须为正整数')
        self.long_lived = long_lived
        self.window_ms, self.quiet_ms = window_ms, quiet_ms
        self.crash_window_ms = crash_window_ms
        self.crash_recovery_lines = crash_recovery_lines
        self.samples = deque()
        self.last = None
        self.last_log = 0
        self.last_activity = 0
        self.prompt = False
        self.crash = False
        self._last_crash_ts = None
        self._healthy_logs_since_crash = 0

    def log(self, event, text):
        self.last_log = event.ts_ms
        if text or event.raw_line.strip():
            lower = text.lower()
            # 先做线性字面筛选，避免在大段结构化载荷上反复运行搜索正则。
            self.prompt = (any(hint in lower for hint in _PROMPT_HINTS)
                           and bool(_PROMPT.search(text.strip())))
            raw = event.raw_line.strip()
            data = None
            if raw.startswith('{'):
                try:
                    data = json.loads(raw)
                except ValueError:
                    data = None
            if isinstance(data, dict):
                levels = {data[k].upper() for k in ('level', 'severity', 'loglevel')
                          if isinstance(data.get(k), str) and data[k].upper() in _LEVEL_NAMES}
            else:
                level = _LEVEL.match(raw)
                if level is None:
                    header = _HEADER.search(raw[:128])
                    level = _LEVEL.search(raw[:256], header.end()) if header else None
                levels = {level[1].upper()} if level else set()
            is_error_line = bool(levels & {'ERROR', 'FATAL', 'CRITICAL'})
            is_crash_line = not levels and bool(_FAILURE.match(text.strip()))
            if is_crash_line or is_error_line:
                self.crash = True
                self._last_crash_ts = event.ts_ms
                self._healthy_logs_since_crash = 0
            elif (self.crash and self._last_crash_ts is not None
                  and event.ts_ms - self._last_crash_ts >= self.crash_window_ms):
                self._healthy_logs_since_crash += 1
                if self._healthy_logs_since_crash >= self.crash_recovery_lines:
                    self.crash = False
                    self._last_crash_ts = None
                    self._healthy_logs_since_crash = 0

    def pulse(self, sample):
        previous = self.last
        if previous is not None and sample.alive:
            if (any(getattr(sample, name) is not None and getattr(previous, name) is not None
                    and getattr(sample, name) > getattr(previous, name)
                    for name in ('cpu_total_ms', 'io_read_bytes', 'io_write_bytes'))
                    or (sample.child_count is not None and previous.child_count is not None
                        and sample.child_count != previous.child_count)):
                self.last_activity = sample.ts_ms
        self.last = sample
        self.samples.append(sample)
        while len(self.samples) > 2 and self.samples[1].ts_ms < sample.ts_ms - self.window_ms:
            self.samples.popleft()

    def state(self, ts_ms, *, finished=False):
        last = self.last
        if last is None:
            if self.prompt:
                return SignalPhase.BLOCKED_YIELD, None
            if finished and not self.long_lived:
                if self.crash:
                    return SignalPhase.STALLED_DRIFT, None
                return SignalPhase.SETTLED_DONE, ts_ms
            return SignalPhase.STREAMING, None
        quiet = ts_ms - max(self.last_activity, self.last_log) >= self.quiet_ms
        # 让渡必须由静默体征佐证；该状态优先于采集超时造成的退出码。
        # 无换行提示可能在 EOF 才被录制；体征的静默历史仍是有效证据。
        if ts_ms - self.last_activity >= self.quiet_ms and self.prompt:
            return SignalPhase.BLOCKED_YIELD, None
        if not last.alive:
            if last.exit_code not in (None, 0):
                return SignalPhase.STALLED_DRIFT, None
            if self.crash:
                recovered = (last.exit_code == 0 and self._last_crash_ts is not None
                             and last.ts_ms - self._last_crash_ts >= self.crash_window_ms
                             and self.last_activity > self._last_crash_ts)
                if not recovered:
                    return SignalPhase.STALLED_DRIFT, None
                self.crash = False
                self._last_crash_ts = None
                self._healthy_logs_since_crash = 0
            return SignalPhase.SETTLED_DONE, last.ts_ms
        if quiet and last.window_responding is False:
            return SignalPhase.STALLED_DRIFT, None
        first = self.samples[0]
        elapsed = last.ts_ms - first.ts_ms
        if (last.cpu_total_ms is not None and first.cpu_total_ms is not None
                and (last.cpu_total_ms - first.cpu_total_ms) / max(1, elapsed) >= 0.02
                and ts_ms - last.ts_ms <= self.window_ms):
            return SignalPhase.DEEP_COMPUTING, None
        if quiet:
            if last.net_active is True and last.window_responding is not False:
                return SignalPhase.STREAMING, None
            if all(getattr(sample, name) is not None for sample in (first, last)
                   for name in ('cpu_total_ms', 'io_read_bytes', 'io_write_bytes')):
                return SignalPhase.STALLED_DRIFT, None
        return SignalPhase.STREAMING, None

    def diagnostics(self, ts_ms: int) -> dict[str, object]:
        last = self.last
        return {
            'quiet_ms': max(0, ts_ms - max(self.last_activity, self.last_log)),
            'net_waiting': bool(last is not None and last.alive and last.net_active is True
                                and last.window_responding is not False),
            'prompt_detected': self.prompt,
            'window_responding': last.window_responding if last is not None else None,
        }
