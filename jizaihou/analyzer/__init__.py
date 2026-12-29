"""Static analyzer, trainer table, and portable JCT bundle exports (lazy-loaded)."""

from __future__ import annotations

from importlib import import_module as _import_module

_LAZY_EXPORTS: dict[str, str] = {
    "EntryStructuralFingerprint": "jct_bundle",
    "JCT_FORMAT_VERSION": "jct_bundle",
    "JctBundle": "jct_bundle",
    "RebindMatch": "jct_bundle",
    "RebindReport": "jct_bundle",
    "export_jct_bundle": "jct_bundle",
    "load_jct_bundle": "jct_bundle",
    "rebind_bundle_to_slot": "jct_bundle",
    "rebind_bundle_to_table": "jct_bundle",
    "PolyglotScanner": "polyglot",
    "SUPPORTED_POLYGLOT_LANGUAGES": "polyglot",
    "strip_comments_and_strings": "polyglot",
    "AsyncDeepMiner": "trainer_table",
    "BaseCommandEntry": "trainer_table",
    "DeepDigJob": "trainer_table",
    "DeepSlice": "trainer_table",
    "JizaiTrainerTable": "trainer_table",
    "QuickTableBuilder": "trainer_table",
    "StateAddressEntry": "trainer_table",
    "compute_repo_fingerprint": "trainer_table",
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
    "AsyncDeepMiner",
    "BaseCommandEntry",
    "DeepDigJob",
    "DeepSlice",
    "EntryStructuralFingerprint",
    "JCT_FORMAT_VERSION",
    "JctBundle",
    "JizaiTrainerTable",
    "PolyglotScanner",
    "QuickTableBuilder",
    "RebindMatch",
    "RebindReport",
    "SUPPORTED_POLYGLOT_LANGUAGES",
    "StateAddressEntry",
    "compute_repo_fingerprint",
    "export_jct_bundle",
    "load_jct_bundle",
    "rebind_bundle_to_slot",
    "rebind_bundle_to_table",
    "strip_comments_and_strings",
]
