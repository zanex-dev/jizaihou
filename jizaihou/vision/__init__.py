"""Zero-dependency visual PNG decoding, anchor catalog, and pyramid patch matching."""

from __future__ import annotations

from jizaihou.vision.patch_matcher import (
    AnchorCatalog,
    AnchorSpec,
    PatchAnchorGrounder,
    PatchMatchResult,
    PatchTemplateMatcher,
)
from jizaihou.vision.png_codec import (
    MAX_DECOMPRESSED_BYTES,
    MAX_PNG_HEIGHT,
    MAX_PNG_PIXELS,
    MAX_PNG_WIDTH,
    PngDecodeError,
    decode_png_to_rgba,
)
from jizaihou.vision.roi_reader import (
    OcrBackend,
    RoiReadResult,
    RoiTextReader,
    WinRtOcrBackend,
    compute_roi_pixel_diff,
)
from jizaihou.vision.workflow_runner import (
    ScheduledWatchJob,
    VisualAnchorRunner,
    VisualStepRule,
)

__all__ = [
    "VisionRoiSignalSource",
    "AnchorCatalog",
    "AnchorSpec",
    "MAX_DECOMPRESSED_BYTES",
    "MAX_PNG_HEIGHT",
    "MAX_PNG_PIXELS",
    "MAX_PNG_WIDTH",
    "OcrBackend",
    "PatchAnchorGrounder",
    "PatchMatchResult",
    "PatchTemplateMatcher",
    "PngDecodeError",
    "RoiReadResult",
    "RoiTextReader",
    "ScheduledWatchJob",
    "VisualAnchorRunner",
    "VisualStepRule",
    "WinRtOcrBackend",
    "compute_roi_pixel_diff",
    "decode_png_to_rgba",
]


def __getattr__(name: str):
    if name == 'VisionRoiSignalSource':
        from .signal_source import VisionRoiSignalSource
        return VisionRoiSignalSource
    raise AttributeError(name)
