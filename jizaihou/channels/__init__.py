"""Four-tier channel drivers for jizaihou."""

from jizaihou.channels.base import ChannelDriver, UnsupportedChannelError
from jizaihou.channels.tier0_programmatic import Tier0ProgrammaticDriver
from jizaihou.channels.tier1_cdp import CdpProtocolError, LoopbackCdpClient, Tier1CdpDriver
from jizaihou.channels.tier1_com import ComBackend, PowerShellComBackend, Tier1ComDriver
from jizaihou.channels.tier2_uia import SemanticTreePruner, Tier2SemanticUiaDriver, UiaBackend
from jizaihou.channels.tier3_visual import (
    CaptureBackend,
    InputBackend,
    RgbaFrame,
    Tier3VisualFallbackDriver,
    VisualGrounder,
    encode_rgba_to_png,
)

__all__ = [
    "CaptureBackend",
    "CdpProtocolError",
    "ChannelDriver",
    "ComBackend",
    "InputBackend",
    "LoopbackCdpClient",
    "PowerShellComBackend",
    "RgbaFrame",
    "SemanticTreePruner",
    "Tier0ProgrammaticDriver",
    "Tier1CdpDriver",
    "Tier1ComDriver",
    "Tier2SemanticUiaDriver",
    "Tier3VisualFallbackDriver",
    "UiaBackend",
    "UnsupportedChannelError",
    "VisualGrounder",
    "encode_rgba_to_png",
]
