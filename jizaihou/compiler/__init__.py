"""Jizaishiki skill compiler package."""

from jizaihou.compiler.demo_recorder import DemoClickSample, DemonstrationRecorder
from jizaihou.compiler.weaver import JizaishikiCompiler

__all__ = ["DemoClickSample", "DemonstrationRecorder", "JizaishikiCompiler"]

__all__ += ["SignalTriggerRule", "SignalTriggerOutcome", "SignalRuleTrigger"]
__all__ += ["OodaController", "OodaStepOutcome", "build_escalation_packet", "should_escalate"]
__all__ += ["CandidateStagingGate"]


def __getattr__(name: str):
    if name == 'CandidateStagingGate':
        from .staging import CandidateStagingGate
        return CandidateStagingGate
    if name in ('OodaController', 'OodaStepOutcome', 'build_escalation_packet', 'should_escalate'):
        from . import ooda_loop
        return getattr(ooda_loop, name)
    if name in ('SignalTriggerRule', 'SignalTriggerOutcome', 'SignalRuleTrigger'):
        from . import signal_trigger
        return getattr(signal_trigger, name)
    raise AttributeError(name)
