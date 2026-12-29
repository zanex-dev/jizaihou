"""Jizai Reality Protocol (JRP/1.1) package exports (lazy-loaded)."""

from __future__ import annotations

from importlib import import_module as _import_module

_LAZY_EXPORTS: dict[str, str] = {
    "CdpPortScanner": "cdp_bridge",
    "CdpVirtualStateSlot": "cdp_bridge",
    "PersistentCdpSession": "cdp_bridge",
    "SlotAnnouncement": "discovery",
    "SlotDiscoveryRegistry": "discovery",
    "JRP_METHODS": "jrp",
    "JRP_VERSION": "jrp",
    "JRP_WRITE_METHODS": "jrp",
    "LOOPBACK_HOSTS": "jrp",
    "STATE_OPERATIONS": "jrp",
    "VALID_ACCESS_MODES": "jrp",
    "JrpLoopbackClient": "jrp",
    "JrpProtocolError": "jrp",
    "JrpSlotServer": "jrp",
    "Tier0RealityProtocolDriver": "jrp",
    "mount_reality_slot": "jrp",
    "parse_loopback_endpoint": "jrp",
}


def __getattr__(name: str):
    submod = _LAZY_EXPORTS.get(name)
    if submod is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(_import_module(f".{submod}", __name__), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "CdpPortScanner",
    "CdpVirtualStateSlot",
    "JRP_METHODS",
    "JRP_VERSION",
    "JRP_WRITE_METHODS",
    "JrpLoopbackClient",
    "JrpProtocolError",
    "JrpSlotServer",
    "LOOPBACK_HOSTS",
    "PersistentCdpSession",
    "STATE_OPERATIONS",
    "SlotAnnouncement",
    "SlotDiscoveryRegistry",
    "Tier0RealityProtocolDriver",
    "VALID_ACCESS_MODES",
    "mount_reality_slot",
    "parse_loopback_endpoint",
]
