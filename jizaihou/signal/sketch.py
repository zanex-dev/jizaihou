"""自信息、转移稀有度与 EWMA/CUSUM 变点的 512 字节简报。"""

from collections import Counter, deque
from heapq import nlargest
from math import log2
import re


_ANOMALY = re.compile(r'error|fatal|fail|critical|warning|paused|halt|inactive|exception', re.I)


def _clip(text, size):
    return text.encode('utf-8')[:size].decode('utf-8', errors='ignore')


class ColdStartSketchBuilder:
    def __init__(self, window_size: int | None = None):
        if window_size is not None and (type(window_size) is not int or window_size <= 0):
            raise ValueError('window_size 须为正整数或 None')
        self.window_size = window_size
        self._events = deque(maxlen=window_size)
        self._raw_counts, self._aliases = Counter(), {}
        self.counts, self.transitions, self.outgoing = Counter(), Counter(), Counter()
        self.last, self._rarity = {}, {}
        self.baseline = self.cusum = 0.0
        self.spike = False
        self.last_spike = 0
        self._position, self._last_spike, self._epoch = 0, -1, None
        self._values, self._minima = deque(), deque()
        self._prefix = 0.0
        self._decay = 0.95 ** window_size if window_size is not None else 0.0
        self._reanchor_every = max(window_size * 4, 512) if window_size is not None else 0

    def _reanchor(self) -> None:
        if self._minima:
            shift = self._minima[0][1]
            if shift:
                self._prefix -= shift
                self._minima = deque((pos, val - shift) for pos, val in self._minima)
        acc = 0.0
        for item in self._values:
            acc = 0.95 * acc + 0.05 * item
        self.baseline = acc

    @staticmethod
    def _drop(counter, key):
        counter[key] -= 1
        if not counter[key]:
            del counter[key]

    def observe(self, label: str) -> None:
        # 未开启滑窗时保留旧版事后统计，确保默认离线简报逐字兼容。
        if self.window_size is None:
            self._events.append(label)
            return
        aliases = self._aliases
        evicted_value = 0.0
        if len(self._events) == self.window_size:
            raw = self._events.popleft()
            old = aliases.get(raw, raw)
            self._drop(self.counts, old)
            if self._events:
                target = aliases.get(self._events[0], self._events[0])
                self._drop(self.transitions, (old, target))
                self._drop(self.outgoing, old)
            if old not in self.counts:
                self.last.pop(old, None)
                self._rarity.pop(old, None)
            self._drop(self._raw_counts, raw)
            if raw not in self._raw_counts:
                aliases.pop(raw, None)
            evicted_value = self._values.popleft()
        current = aliases.get(label, label)
        previous = aliases.get(self._events[-1], self._events[-1]) if self._events else None
        self._events.append(label)
        self._raw_counts[label] += 1
        self.counts[current] += 1
        n, k = len(self._events), len(self.counts)
        rarity = 0.0
        if previous is not None:
            pair = previous, current
            self.transitions[pair] += 1
            self.outgoing[previous] += 1
            rarity = -log2((self.transitions[pair] + 1) / (self.outgoing[previous] + k))
        value = -log2((self.counts[current] + 1) / (n + k)) + rarity
        self.last[current], self._rarity[current] = self._position, rarity
        # 因果惊奇度：EWMA 减去离窗贡献，CUSUM 用单调前缀队列摊销更新。
        self._prefix += value - self.baseline - 0.5 if self._position else 0.0
        while self._minima and self._minima[-1][1] >= self._prefix:
            self._minima.pop()
        self._minima.append((self._position, self._prefix))
        while self._minima[0][0] < self._position - n:
            self._minima.popleft()
        self.cusum = max(0.0, self._prefix - self._minima[0][1])
        self.baseline = (0.95 * self.baseline + 0.05 * value
                         - 0.05 * self._decay * evicted_value)
        if self.baseline < 0.0:
            self.baseline = 0.0
        self._values.append(value)
        if self.cusum > 6:
            self._last_spike = self._position
        self.spike = self._last_spike >= max(0, self._position - n + 1)
        self.last_spike = int(self.spike)
        self._position += 1
        if (self._reanchor_every and self._position % self._reanchor_every == 0) or abs(self._prefix) > 1e6:
            self._reanchor()

    def _fold(self, resolve, epoch):
        if self.window_size is None:
            self._aliases = {key: canonical for key in set(self._events)
                             if (canonical := resolve(key)) != key}
            self._epoch = epoch
            return
        keys = self._raw_counts.keys() | self.counts.keys()
        mapped = {key: resolve(key) for key in keys}
        self._aliases = {key: mapped[key] for key in self._raw_counts if key != mapped[key]}
        for name in ('counts', 'outgoing'):
            folded = Counter()
            for key, count in getattr(self, name).items():
                folded[mapped[key]] += count
            setattr(self, name, folded)
        edges = Counter()
        for (source, target), count in self.transitions.items():
            edges[mapped[source], mapped[target]] += count
        self.transitions = edges
        last, rarity = {}, {}
        for key, position in self.last.items():
            target = mapped[key]
            if position >= last.get(target, -1):
                last[target], rarity[target] = position, self._rarity[key]
        self.last, self._rarity, self._epoch = last, rarity, epoch

    def render(self, phase, *, resolve=None, epoch: int | None = None) -> str:
        if resolve is not None and epoch is not None and epoch != self._epoch:
            self._fold(resolve, epoch)
        if self.window_size is None:
            return self.build(phase, tuple(self._aliases.get(key, key) for key in self._events))
        n, k = len(self._events), len(self.counts)
        # 转移稀有度在到达时记录；render 不扫描事件或转移边，仅扫描去重键。
        scores = {key: -log2((count + 1) / (n + k)) + self._rarity[key]
                  for key, count in self.counts.items()}
        self.last_spike = int(self.spike)
        return self._format(phase, self.counts, scores, self.last, n, self.spike,
                            start=self._position - n)

    def build(self, phase, templates):
        counts = Counter(templates)
        n, k = len(templates), len(counts)
        information = {e: -log2((c + 1) / (n + k)) for e, c in counts.items()}
        transitions = Counter(zip(templates, templates[1:]))
        outgoing = Counter(templates[:-1])
        values = {pair: information[pair[1]] - log2((c + 1) / (outgoing[pair[0]] + k))
                  for pair, c in transitions.items()}
        scores, last = information.copy(), {}
        for (_, event), value in values.items():
            if value > scores[event]:
                scores[event] = value
        baseline = cusum = 0.0
        spike = False
        previous = None
        for i, event in enumerate(templates):
            value = values[previous, event] if i else information[event]
            if i:
                cusum += value - baseline - 0.5
                if cusum < 0:
                    cusum = 0.0
                if cusum > 6:
                    spike = True
            baseline += 0.05 * (value - baseline)
            last[event] = i
            previous = event
        self.last_spike = int(spike)
        return self._format(phase, counts, scores, last, n, spike)

    @staticmethod
    def _format(phase, counts, scores, last, n, spike, *, start=0):
        ranked = nlargest(3, counts, key=lambda e: scores[e] + 2 * (last[e] - start) / max(n, 1)
                         + 3 * bool(_ANOMALY.search(e)))
        header = (f'phase={phase.value}; lines={n}; groups={len(counts)}; '
                  f'surprise={max(scores.values(), default=0.0):.2f}; spike={int(spike)}; ')
        focus = 'focus=' + ' | '.join(f'{_clip(e, 90)} ({counts[e]})' for e in ranked[:3])
        background = '; background=' + ' | '.join(f'{_clip(e, 45)} ({c})'
                                                  for e, c in counts.most_common(2))
        budget = 512 - len(header.encode()) - len(background.encode())
        return header + _clip(focus, max(0, budget)) + background
