"""Host ecosystem bridges for jizaihou (Stdio MCP, Rasen, Reiji, Shinobu, and Star Panel)."""

from jizaihou.bridges.mcp_stdio import JizaiMcpServer, JizaiToolSpec, build_jizai_tool_specs
from jizaihou.bridges.rasen import JizaiRasenPlugin, make_jrp_state_probe, make_visual_roi_probe
from jizaihou.bridges.reiji import JizaiReijiPlugin
from jizaihou.bridges.shinobu import JizaiShinobuPlugin
from jizaihou.bridges.star_panel import JizaiStarPanelPlugin


def __getattr__(name):
    if name == "JizaiWebWorkbench":
        from jizaihou.bridges.web_ui import JizaiWebWorkbench
        return JizaiWebWorkbench
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "JizaiMcpServer",
    "JizaiRasenPlugin",
    "JizaiReijiPlugin",
    "JizaiShinobuPlugin",
    "JizaiStarPanelPlugin",
    "JizaiToolSpec",
    "JizaiWebWorkbench",
    "build_jizai_tool_specs",
    "make_jrp_state_probe",
    "make_visual_roi_probe",
]
