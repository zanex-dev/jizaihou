"""双轨流水线的最小公共契约；插件仅需实现相应槽位。"""

from dataclasses import dataclass
from typing import Callable, Protocol

from .schema import EpisodeBundle, LogLineEvent, ProcessPulseSample, SignalPhase


@dataclass(frozen=True, slots=True)
class EpisodePrediction:
    final_phase: SignalPhase = SignalPhase.STREAMING
    settled_at_ms: int | None = None
    template_ids: tuple[str, ...] = ()
    cold_start_sketch: str = ""
    settled_events_ms: tuple[int, ...] = ()
    quiet_ms: int = 0
    net_waiting: bool = False


class SignalAlgorithmProtocol(Protocol):
    def predict(self, episode: EpisodeBundle) -> EpisodePrediction: ...


class LogAdapterProtocol(Protocol):
    def adapt(self, event: LogLineEvent) -> str: ...


class TemplateMinerProtocol(Protocol):
    def feed(self, text: str) -> str: ...


class PhaseRuleProtocol(Protocol):
    def log(self, event: LogLineEvent, text: str) -> None: ...
    def pulse(self, sample: ProcessPulseSample) -> None: ...
    def state(self, ts_ms: int, *, finished: bool = False) -> tuple[SignalPhase, int | None]: ...


class SketchBuilderProtocol(Protocol):
    def build(self, phase: SignalPhase, templates: tuple[str, ...]) -> str: ...


class SignalComponentRegistry:
    """显式实例级注册；工厂为每条流创建独立状态，无全局插件副作用。"""

    def __init__(self):
        self._factories: dict[str, Callable] = {}

    def register(self, slot: str, factory: Callable) -> None:
        if slot not in {"adapter", "miner", "phase", "sketch"}:
            raise ValueError("未知信号扩展槽")
        if not callable(factory):
            raise TypeError("扩展槽须注册工厂")
        self._factories[slot] = factory

    def unregister(self, slot: str) -> None:
        self._factories.pop(slot, None)

    def create(self, slot: str, fallback: Callable, *args):
        return self._factories.get(slot, fallback)(*args)
