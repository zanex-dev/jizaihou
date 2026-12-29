"""Host ecosystem bridges for jizaihou (Stdio MCP, Rasen, Reiji, Shinobu, Star Panel, and Web UI)."""

from __future__ import annotations

from importlib import import_module as _import_module

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "JizaiMcpServer": ("jizaihou.bridges.mcp_stdio", "JizaiMcpServer"),
    "JizaiRasenPlugin": ("jizaihou.bridges.rasen", "JizaiRasenPlugin"),
    "JizaiReijiPlugin": ("jizaihou.bridges.reiji", "JizaiReijiPlugin"),
    "JizaiShinobuPlugin": ("jizaihou.bridges.shinobu", "JizaiShinobuPlugin"),
    "JizaiStarPanelPlugin": ("jizaihou.bridges.star_panel", "JizaiStarPanelPlugin"),
    "JizaiToolSpec": ("jizaihou.bridges.mcp_stdio", "JizaiToolSpec"),
    "JizaiWebWorkbench": ("jizaihou.bridges.web_ui", "JizaiWebWorkbench"),
    "build_jizai_tool_specs": ("jizaihou.bridges.mcp_stdio", "build_jizai_tool_specs"),
    "make_jrp_state_probe": ("jizaihou.bridges.rasen", "make_jrp_state_probe"),
    "make_visual_roi_probe": ("jizaihou.bridges.rasen", "make_visual_roi_probe"),
}


def __getattr__(name: str):
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(_import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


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
