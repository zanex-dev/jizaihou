"""只读 ROI OCR 外部信号源；图形后端仅在首次轮询时构造。"""

from __future__ import annotations

from typing import Any

from jizaihou.signal.sanitizer import SignalSanitizer
from jizaihou.signal.schema import LogLineEvent
from jizaihou.signal.sources import SourceCapabilityTier
from jizaihou.vision.roi_reader import RoiTextReader


class VisionRoiSignalSource:
    tier = SourceCapabilityTier.OPTIONAL

    def __init__(self, hwnd: int, roi: tuple[int, int, int, int] | None = None, *,
                 lang: str = "", roi_reader: RoiTextReader | None = None,
                 source_id: str | None = None, emit_unchanged: bool = False,
                 sanitizer: SignalSanitizer | None = None):
        self.hwnd, self.roi, self.lang = hwnd, roi, lang
        self._reader = roi_reader
        self._sanitizer = sanitizer or SignalSanitizer(strip_ansi=True)
        self.source_id = self._sanitizer.sanitize_text(source_id or f'vision_roi:{hwnd}')
        self.emit_unchanged = emit_unchanged
        self._last_text = ""
        self._status, self._last_error = 'active', None

    def poll(self, ts_ms: int) -> tuple[LogLineEvent, ...]:
        if self._status == 'closed':
            return ()
        try:
            if self._reader is None:
                from jizaihou.backends import Win32CaptureBackend

                self._reader = RoiTextReader(Win32CaptureBackend())
            result = self._reader.read_roi(self.hwnd, self.roi, lang=self.lang)
            text = self._sanitizer.sanitize_text(result.text)
            text = '\n'.join(' '.join(line.split()) for line in text.splitlines() if line.strip())
            self._status, self._last_error = 'active', None
            changed = text != self._last_text
            self._last_text = text
            if text and (changed or self.emit_unchanged):
                return (LogLineEvent(ts_ms, 'roi_ocr', text, self.source_id),)
        except Exception as exc:
            self._status = 'degraded'
            self._last_error = self._sanitizer.sanitize_text(f'{type(exc).__name__}: {exc}')[:240]
        return ()

    def capability_status(self) -> dict[str, Any]:
        return dict(tier=self.tier.value, source='vision_roi', status=self._status,
                    hwnd=self.hwnd, roi=self.roi, last_error=self._last_error)

    def close(self) -> None:
        self._status = 'closed'
