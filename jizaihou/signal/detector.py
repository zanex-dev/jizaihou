"""默认白帽插件的组装根；内核无需知道具体实现。"""

from .adapters import UniversalLogAdapter
from .contracts import SignalComponentRegistry
from .kernel import SignalStreamKernel
from .phases import JointPhaseRule
from .sketch import ColdStartSketchBuilder
from .templates import OnlineTemplateMiner


class JointSignalDetector:
    def __init__(self, registry=None):
        self.registry = registry if registry is not None else SignalComponentRegistry()

    def open(self, meta, *, window_size: int | None = None, sample_limit: int = 0,
             quiet_ms: int | None = None):
        if quiet_ms is not None and (type(quiet_ms) is not int or quiet_ms <= 0):
            raise ValueError('quiet_ms 须为正整数或 None')
        effective_quiet = quiet_ms if quiet_ms is not None else getattr(meta, 'quiet_ms', None)
        phase_factory = (
            JointPhaseRule if effective_quiet is None
            else lambda long_lived: JointPhaseRule(long_lived, quiet_ms=effective_quiet)
        )
        registry = self.registry
        return SignalStreamKernel(
            registry.create('adapter', UniversalLogAdapter, meta.log_format),
            registry.create('miner', OnlineTemplateMiner),
            registry.create('phase', phase_factory, meta.long_lived),
            registry.create('sketch', lambda: ColdStartSketchBuilder(window_size=window_size)),
            window_size=window_size, sample_limit=sample_limit,
        )

    def predict(self, episode):
        return self.open(episode.meta).replay(episode)
