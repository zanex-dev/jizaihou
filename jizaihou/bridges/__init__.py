"""Host ecosystem bridges for jizaihou (Stdio MCP, Rasen, Reiji, Shinobu, and Star Panel)."""

from jizaihou.bridges.mcp_stdio import JizaiMcpServer, JizaiToolSpec, build_jizai_tool_specs
from jizaihou.bridges.rasen import JizaiRasenPlugin, make_jrp_state_probe, make_visual_roi_probe
from jizaihou.bridges.reiji import JizaiReijiPlugin
from jizaihou.bridges.shinobu import JizaiShinobuPlugin
from jizaihou.bridges.star_panel import JizaiStarPanelPlugin

__all__ = [
    "JizaiMcpServer",
    "JizaiRasenPlugin",
    "JizaiReijiPlugin",
    "JizaiShinobuPlugin",
    "JizaiStarPanelPlugin",
    "JizaiToolSpec",
    "build_jizai_tool_specs",
    "make_jrp_state_probe",
    "make_visual_roi_probe",
]
