"""仅负责事件路由与回放；具体格式和判定策略由外层注入。"""

from .contracts import (
    EpisodePrediction, LogAdapterProtocol, TemplateMinerProtocol,
    PhaseRuleProtocol, SketchBuilderProtocol,
)
from .schema import LogLineEvent, ProcessPulseSample


class SignalStreamKernel:
    def __init__(self, adapter: LogAdapterProtocol, miner: TemplateMinerProtocol,
                 phase: PhaseRuleProtocol, sketch: SketchBuilderProtocol, *,
                 window_size: int | None = None, sample_limit: int = 0):
        if window_size is not None and (type(window_size) is not int or window_size <= 0):
            raise ValueError('window_size 须为正整数或 None')
        if type(sample_limit) is not int or sample_limit < 0:
            raise ValueError('sample_limit 须为非负整数')
        self.adapter, self.miner, self.phase, self.sketch = adapter, miner, phase, sketch
        self.window_size, self.sample_limit = window_size, sample_limit
        self.template_ids = []
        self.ts_ms = 0
        self._settled_events = []
        self._samples, self._sample_counts, self._sequence = {}, {}, 0

    def feed(self, event: LogLineEvent | ProcessPulseSample) -> None:
        if event.ts_ms < self.ts_ms:
            raise ValueError("流式事件须按时间非递减喂入")
        self.ts_ms = event.ts_ms
        if isinstance(event, LogLineEvent):
            text = self.adapter.adapt(event)
            label = self.miner.feed(text)
            self.template_ids.append(label)
            if self.sample_limit:
                values = self._samples.setdefault(label, [])
                values.append((self._sequence, text))
                del values[:-self.sample_limit]
                self._sequence += 1
                self._sample_counts[label] = self._sample_counts.get(label, 0) + 1
            if self.window_size is not None and len(self.template_ids) > self.window_size:
                removed = self.template_ids[0]
                del self.template_ids[:-self.window_size]
                if self.sample_limit:
                    self._sample_counts[removed] -= 1
                    if not self._sample_counts[removed]:
                        del self._sample_counts[removed]
                        self._samples.pop(removed, None)
            observe = getattr(self.sketch, 'observe', None)
            if observe is not None and getattr(self.sketch, 'render', None) is not None:
                observe(label)
            self.phase.log(event, text)
        elif isinstance(event, ProcessPulseSample):
            self.phase.pulse(event)
        else:
            raise TypeError("未知信号事件")
        self._record_settle(False)

    def _record_settle(self, finished):
        phase, settled = self.phase.state(self.ts_ms, finished=finished)
        if settled is not None and (not self._settled_events or self._settled_events[-1] != settled):
            self._settled_events.append(settled)
        return phase, settled

    def snapshot(self, ts_ms=None, *, finished=False) -> EpisodePrediction:
        if ts_ms is not None:
            self.ts_ms = max(ts_ms, self.ts_ms)
        phase, settled = self._record_settle(finished)
        templates = tuple(self.template_ids)
        canonicalize = getattr(self.miner, 'canonicalize', None)
        resolve = getattr(self.miner, 'resolve', None)
        if self.window_size is not None and resolve is not None:
            aliases = {label: resolve(label) for label in set(templates)}
            templates = tuple(aliases[label] for label in templates)
        elif canonicalize is not None:
            templates = tuple(canonicalize(templates))
        render = getattr(self.sketch, 'render', None)
        if (render is not None and getattr(self.sketch, 'observe', None) is not None
                and (canonicalize is None or resolve is not None)):
            sketch = render(phase, resolve=resolve, epoch=getattr(self.miner, 'epoch', None))
        else:
            sketch = self.sketch.build(phase, templates)
        diagnostics = getattr(self.phase, 'diagnostics', None)
        facts = diagnostics(self.ts_ms) if diagnostics is not None else {}
        return EpisodePrediction(phase, settled, templates, sketch, tuple(self._settled_events),
                                 facts.get('quiet_ms', 0), facts.get('net_waiting', False))

    def recent_samples(self) -> dict[str, str]:
        """返回入口已脱敏、适配后的最新样本副本；按需折叠标签别名。"""
        resolve = getattr(self.miner, 'resolve', None)
        newest = {}
        for label, values in self._samples.items():
            key = resolve(label) if resolve is not None else label
            value = values[-1]
            if key not in newest or value[0] > newest[key][0]:
                newest[key] = value
        return {key: value[1] for key, value in newest.items()}

    def finish(self, ts_ms=None) -> EpisodePrediction:
        return self.snapshot(ts_ms, finished=True)

    def replay(self, episode) -> EpisodePrediction:
        # 两个输入轨道本已排序，线性归并；同刻日志先于脉冲。
        logs, pulses = episode.logs, episode.pulses
        i = j = 0
        while i < len(logs) or j < len(pulses):
            if j == len(pulses) or (i < len(logs) and logs[i].ts_ms <= pulses[j].ts_ms):
                self.feed(logs[i])
                i += 1
            else:
                self.feed(pulses[j])
                j += 1
        return self.finish(episode.meta.duration_ms)
