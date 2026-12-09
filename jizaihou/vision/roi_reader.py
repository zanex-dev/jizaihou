"""Zero-dependency HWND ROI text reader (WinRT OCR) and frame pixel differ."""

from __future__ import annotations

from dataclasses import dataclass
import base64
import json
import re
import subprocess
import sys
from typing import Protocol, runtime_checkable

from jizaihou.channels.tier3_visual import CaptureBackend, RgbaFrame

_NUMBER_PATTERN = re.compile(r"(?<![A-Za-z0-9_])[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?")

_PS_WINRT_OCR_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$raw = [Console]::In.ReadToEnd()
$req = ConvertFrom-Json -InputObject $raw
$pngBytes = [Convert]::FromBase64String([string]$req.png_b64)
$langTag = [string]$req.lang

Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
$null = [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType = WindowsRuntime]
$null = [Windows.Storage.Streams.DataWriter, Windows.Storage.Streams, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType = WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Globalization.Language, Windows.Globalization, ContentType = WindowsRuntime]

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]

function Await-WinRt([object]$WinRtTask, [Type]$ResultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

$stream = [Windows.Storage.Streams.InMemoryRandomAccessStream]::new()
$writer = $null
try {
    $writer = [Windows.Storage.Streams.DataWriter]::new($stream)
    $writer.WriteBytes($pngBytes)
    $null = Await-WinRt ($writer.StoreAsync()) ([uint32])
    $null = Await-WinRt ($writer.FlushAsync()) ([bool])
    $stream.Seek(0)
    $decoder = Await-WinRt ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $bitmap = Await-WinRt ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
    try {
        if ($langTag -and $langTag.Trim().Length -gt 0) {
            $language = [Windows.Globalization.Language]::new($langTag.Trim())
            $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($language)
        } else {
            $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
        }
        if ($null -eq $engine) {
            $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
        }
        if ($null -eq $engine) {
            throw "Windows.Media.Ocr.OcrEngine is unavailable"
        }
        $ocrResult = Await-WinRt ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
        $out = @{ text = [string]$ocrResult.Text }
        [Console]::Out.Write((ConvertTo-Json -InputObject $out -Compress))
    } finally {
        if ($null -ne $bitmap) { $bitmap.Dispose() }
    }
} finally {
    try {
        if ($null -ne $writer) {
            try { $null = $writer.DetachStream() } finally { $writer.Dispose() }
        }
    } finally { $stream.Dispose() }
}
""".strip()


def _extract_numbers(text: str) -> tuple[float, ...]:
    """Extract numeric tokens (integers, floats, comma-grouped) from OCR text."""
    results: list[float] = []
    for match in _NUMBER_PATTERN.finditer(text):
        token = match.group(0).replace(",", "")
        try:
            results.append(float(token))
        except ValueError:
            continue
    return tuple(results)


@runtime_checkable
class OcrBackend(Protocol):
    """PNG-to-text backend; HTTP use requires explicit supports_in_memory=True.

    Legacy local consumers need only recognize_png; HTTP also refuses requires_temp_file=True.
    """

    def recognize_png(self, png_bytes: bytes, *, lang: str = "") -> str:
        """Recognize text from encoded PNG bytes."""
        ...


class WinRtOcrBackend:
    """Zero-dependency Windows WinRT OCR backend via hidden PowerShell invocation."""

    supports_in_memory = True
    requires_temp_file = False

    def __init__(
        self,
        *,
        executable: str = "powershell",
        timeout: float = 15.0,
        platform: str | None = None,
    ) -> None:
        self._executable = executable
        self._timeout = float(timeout)
        self._platform = sys.platform if platform is None else platform

    def build_command(self) -> list[str]:
        return [
            self._executable,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _PS_WINRT_OCR_SCRIPT,
        ]

    def recognize_png(self, png_bytes: bytes, *, lang: str = "") -> str:
        if self._platform != "win32":
            raise RuntimeError(
                f"WinRtOcrBackend is only supported on Windows (current: {self._platform})"
            )
        if not isinstance(png_bytes, (bytes, bytearray)):
            raise TypeError("png_bytes must be bytes")
        if not isinstance(lang, str) or len(lang) > 64 or "\x00" in lang:
            raise ValueError("invalid OCR language")
        if not png_bytes:
            return ""

        payload = json.dumps(
            {"png_b64": base64.b64encode(png_bytes).decode("ascii"), "lang": lang},
            separators=(",", ":"),
        )
        completed = subprocess.run(
            self.build_command(), input=payload, shell=False, capture_output=True,
            text=True, encoding="utf-8", errors="strict", timeout=self._timeout,
            check=False, creationflags=int(getattr(subprocess, "CREATE_NO_WINDOW", 0)),
        )
        if completed.returncode != 0:
            raise RuntimeError(f"WinRT OCR failed (rc={completed.returncode})")
        stdout = completed.stdout.strip()
        if not stdout:
            return ""
        parsed = json.loads(stdout)
        if isinstance(parsed, dict):
            return str(parsed.get("text") or "").strip()
        return str(parsed).strip()


@dataclass(frozen=True)
class RoiReadResult:
    """Result of capturing an HWND ROI and running OCR."""

    text: str
    numbers: tuple[float, ...]
    first_number: float | None
    roi: tuple[int, int, int, int] | None


class RoiTextReader:
    """Capture an HWND (or cropped ROI) and extract text + parsed numbers."""

    def __init__(
        self,
        capture_backend: CaptureBackend,
        *,
        ocr_backend: OcrBackend | None = None,
    ) -> None:
        self._capture_backend = capture_backend
        self._ocr_backend: OcrBackend = (
            ocr_backend if ocr_backend is not None else WinRtOcrBackend()
        )

    @property
    def capture_backend(self) -> CaptureBackend:
        return self._capture_backend

    @property
    def ocr_backend(self) -> OcrBackend:
        return self._ocr_backend

    def read_roi(
        self,
        hwnd: int,
        roi: tuple[int, int, int, int] | None = None,
        *,
        lang: str = "",
    ) -> RoiReadResult:
        frame = self._capture_backend.capture_window(int(hwnd))
        roi_tuple: tuple[int, int, int, int] | None = None
        if roi is not None:
            if len(roi) != 4:
                raise ValueError("roi must be a 4-tuple (x, y, w, h)")
            roi_tuple = (int(roi[0]), int(roi[1]), int(roi[2]), int(roi[3]))
            frame = frame.crop_roi(roi_tuple)

        png_bytes = frame.to_png()
        raw_text = self._ocr_backend.recognize_png(png_bytes, lang=lang)
        text = str(raw_text or "").strip()
        numbers = _extract_numbers(text)
        first_number = numbers[0] if numbers else None
        return RoiReadResult(
            text=text,
            numbers=numbers,
            first_number=first_number,
            roi=roi_tuple,
        )


def compute_roi_pixel_diff(
    frame_a: RgbaFrame,
    frame_b: RgbaFrame,
    roi: tuple[int, int, int, int] | None = None,
) -> float:
    """Compute mean normalized RGB pixel difference in [0.0, 1.0] between two frames."""
    sub_a = frame_a.crop_roi(roi) if roi is not None else frame_a
    sub_b = frame_b.crop_roi(roi) if roi is not None else frame_b
    if sub_a.width != sub_b.width or sub_a.height != sub_b.height:
        raise ValueError(
            f"Frame dimensions do not match for pixel diff: "
            f"({sub_a.width}x{sub_a.height}) vs ({sub_b.width}x{sub_b.height})"
        )

    raw_a = sub_a.rgba_bytes
    raw_b = sub_b.rgba_bytes
    if raw_a == raw_b:
        return 0.0

    diff_r = sum(abs(a - b) for a, b in zip(raw_a[0::4], raw_b[0::4]))
    diff_g = sum(abs(a - b) for a, b in zip(raw_a[1::4], raw_b[1::4]))
    diff_b = sum(abs(a - b) for a, b in zip(raw_a[2::4], raw_b[2::4]))
    total_channels = sub_a.width * sub_a.height * 3
    ratio = (diff_r + diff_g + diff_b) / (total_channels * 255.0)
    return max(0.0, min(1.0, ratio))
