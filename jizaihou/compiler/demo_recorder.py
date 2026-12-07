"""Closed-source human click demonstration recorder and macro compiler."""

from __future__ import annotations

from dataclasses import dataclass
import re
import struct
import threading
from typing import Any
import zlib

from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.compiler.weaver import JizaishikiCompiler
from jizaihou.core.contracts import CompiledJizaishiki, SemanticNode
from jizaihou.vision.patch_matcher import AnchorCatalog

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _encode_rgba_to_png(frame: RgbaFrame) -> bytes:
    """Encode an RgbaFrame into RFC 2083 8-bit RGBA PNG bytes using pure stdlib."""
    width = frame.width
    height = frame.height
    stride = width * 4
    raw = frame.rgba_bytes
    scanlines = bytearray()
    for row in range(height):
        start = row * stride
        scanlines.append(0)  # Filter type 0 (None)
        scanlines.extend(raw[start : start + stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(scanlines), level=6)
    return (
        _PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _crop_centered_patch(
    frame: RgbaFrame,
    *,
    x: int,
    y: int,
    patch_size: int,
) -> RgbaFrame:
    """Crop a patch_size x patch_size RGBA region centered around (x, y)."""
    pw = min(patch_size, frame.width)
    ph = min(patch_size, frame.height)
    left = max(0, min(x - pw // 2, frame.width - pw))
    top = max(0, min(y - ph // 2, frame.height - ph))

    src = frame.rgba_bytes
    src_stride = frame.width * 4
    dst = bytearray(pw * ph * 4)
    dst_stride = pw * 4
    for row in range(ph):
        src_start = (top + row) * src_stride + left * 4
        dst_start = row * dst_stride
        dst[dst_start : dst_start + dst_stride] = src[src_start : src_start + dst_stride]
    return RgbaFrame(width=pw, height=ph, rgba_bytes=bytes(dst))


def _sanitize_token(value: str, fallback: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", value.strip()).strip("._-")
    return cleaned or fallback


def _match_smallest_semantic_node(
    nodes: Any,
    *,
    x: int,
    y: int,
) -> SemanticNode | None:
    """Find the smallest-area SemanticNode whose rect (left, top, width, height) contains (x, y)."""
    if not nodes:
        return None
    best_node: SemanticNode | None = None
    best_area: int | None = None
    for node in nodes:
        if not isinstance(node, SemanticNode):
            continue
        left, top, width, height = node.rect
        if width <= 0 or height <= 0:
            continue
        if left <= x < left + width and top <= y < top + height:
            area = width * height
            if best_area is None or area < best_area:
                best_area = area
                best_node = node
    return best_node


@dataclass(frozen=True, slots=True)
class DemoClickSample:
    """Recorded human click sample enriched with optional visual anchor and UIA metadata."""

    session_id: str
    step_index: int
    hwnd: int
    x: int
    y: int
    button: str = "left"
    label: str = ""
    anchor_id: str | None = None
    uia_node_id: str | None = None
    uia_role: str | None = None
    uia_name: str | None = None
    uia_rect: tuple[int, int, int, int] | None = None
    uia_patterns: tuple[str, ...] = ()
    is_password: bool = False
    uia_actionable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "step_index": self.step_index,
            "hwnd": self.hwnd,
            "x": self.x,
            "y": self.y,
            "button": self.button,
            "label": self.label,
            "anchor_id": self.anchor_id,
            "uia_node_id": self.uia_node_id,
            "uia_role": self.uia_role,
            "uia_name": self.uia_name,
            "uia_rect": list(self.uia_rect) if self.uia_rect is not None else None,
            "uia_patterns": list(self.uia_patterns),
            "is_password": self.is_password,
        }


class DemonstrationRecorder:
    """Records human click demonstrations into visual anchors + UIA metadata and compiles skills."""

    def __init__(
        self,
        compiler: JizaishikiCompiler,
        catalog: AnchorCatalog,
        *,
        capture_backend: Any = None,
        uia_backend: Any = None,
        patch_size: int = 32,
        max_sessions: int = 64,
        max_samples_per_session: int = 256,
    ) -> None:
        if isinstance(patch_size, bool) or not isinstance(patch_size, int) or patch_size < 4:
            raise ValueError("patch_size must be an integer >= 4")
        self._compiler = compiler
        self._catalog = catalog
        self._capture_backend = capture_backend
        self._uia_backend = uia_backend
        self._patch_size = patch_size
        if any(type(v) is not int or v < 1 for v in (max_sessions, max_samples_per_session)):
            raise ValueError("session and sample limits must be positive integers")
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._max_sessions, self._max_samples = max_sessions, max_samples_per_session

    def _capture_frame(self, hwnd: int) -> RgbaFrame | None:
        backend = self._capture_backend
        if backend is None:
            return None
        if hasattr(backend, "capture_window"):
            frame = backend.capture_window(hwnd)
        elif hasattr(backend, "capture"):
            frame = backend.capture(hwnd)
        elif callable(backend):
            frame = backend(hwnd)
        else:
            return None
        return frame if isinstance(frame, RgbaFrame) else None

    def _query_uia_nodes(self, hwnd: int) -> list[SemanticNode]:
        backend = self._uia_backend
        if backend is None:
            return []
        if hasattr(backend, "collect_nodes"):
            result = backend.collect_nodes(hwnd)
        elif hasattr(backend, "snapshot_window"):
            result = backend.snapshot_window(hwnd)
        elif hasattr(backend, "list_nodes"):
            result = backend.list_nodes(hwnd)
        elif hasattr(backend, "get_nodes"):
            result = backend.get_nodes(hwnd)
        elif callable(backend):
            result = backend(hwnd)
        else:
            return []
        if result is None:
            return []
        return list(result)

    def _get_window_rect(self, hwnd: int):
        query = getattr(self._uia_backend, "get_window_rect", None)
        return query(hwnd) if callable(query) else None

    def get_session(self, session_id: str) -> tuple[DemoClickSample, ...]:
        """Return all recorded click samples for a session."""
        with self._lock:
            return tuple(self._sessions.get(session_id, {}).get("samples", ()))

    def record_click(
        self,
        session_id: str,
        *,
        hwnd: int,
        x: int,
        y: int,
        button: str = "left",
        label: str = "",
    ) -> DemoClickSample:
        """Record a click, crop a centered PNG patch into AnchorCatalog, and match smallest UIA node."""
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string")
        cleaned_session = session_id.strip()
        with self._lock:
            if cleaned_session not in self._sessions:
                if len(self._sessions) >= self._max_sessions:
                    completed = next((k for k, s in self._sessions.items() if s["compiled"]), None)
                    if completed is None:
                        raise RuntimeError("all demonstration sessions are active")
                    del self._sessions[completed]
                self._sessions[cleaned_session] = dict(samples=[], pending=set(), next_index=0,
                                                       generation=object(), compiled=False)
            session = self._sessions[cleaned_session]
            if session["compiled"]:
                raise ValueError("demonstration session is already compiled")
            if len(session["samples"]) + len(session["pending"]) >= self._max_samples:
                raise ValueError("demonstration sample limit exceeded")
            step_index = session["next_index"]
            session["next_index"] += 1
            session["pending"].add(step_index)
            generation = session["generation"]

        try:
            anchor_id, png_bytes = None, None
            frame = self._capture_frame(hwnd)
            if frame is not None and frame.width > 0 and frame.height > 0:
                patch = _crop_centered_patch(frame, x=x, y=y, patch_size=self._patch_size)
                png_bytes = _encode_rgba_to_png(patch)
                safe_session = _sanitize_token(cleaned_session, "session")
                if label.strip():
                    safe_label = _sanitize_token(label, f"step{step_index}")
                    candidate_id = f"demo_{safe_session}_{step_index}_{safe_label}"
                else:
                    candidate_id = f"demo_{safe_session}_{step_index}"
                candidate_id = candidate_id[:128]
                anchor_id = candidate_id

            rect = self._get_window_rect(hwnd)
            screen_x, screen_y = (x + rect[0], y + rect[1]) if rect is not None else (x, y)
            matched_node = _match_smallest_semantic_node(
                self._query_uia_nodes(hwnd),
                x=screen_x,
                y=screen_y,
            )

            sample = DemoClickSample(
                session_id=cleaned_session,
                step_index=step_index,
                hwnd=hwnd,
                x=x,
                y=y,
                button=button,
                label=label,
                anchor_id=anchor_id,
                uia_node_id=matched_node.node_id if matched_node is not None else None,
                uia_role=matched_node.role if matched_node is not None else None,
                uia_name=matched_node.name if matched_node is not None else None,
                uia_rect=matched_node.rect if matched_node is not None else None,
                uia_patterns=matched_node.patterns if matched_node is not None else (),
                is_password=matched_node.is_password if matched_node is not None else False,
                uia_actionable=matched_node.actionable if matched_node is not None else False,
            )
            with self._lock:
                current = self._sessions.get(cleaned_session)
                if current is not session or current["generation"] is not generation:
                    raise RuntimeError("demonstration generation changed")
                if anchor_id is not None:
                    self._catalog.register_bytes(anchor_id, png_bytes)
                session["samples"].append(sample)
                session["samples"].sort(key=lambda s: s.step_index)
            return sample
        finally:
            with self._lock:
                session["pending"].discard(step_index)
                if not any(s.step_index == step_index for s in session["samples"]):
                    session["next_index"] = max([s.step_index for s in session["samples"]] + list(session["pending"]) + [-1]) + 1
                    if not session["samples"] and not session["pending"] and self._sessions.get(cleaned_session) is session:
                        del self._sessions[cleaned_session]

    def compile_session(
        self,
        session_id: str,
        *,
        name: str,
        domain: str = "desktop",
        trigger_pattern: str,
        prefer_uia_invoke: bool = False,
        stage_candidate: bool = False,
    ) -> CompiledJizaishiki:
        """Compile recorded clicks in a session into an HMAC-signed CompiledJizaishiki."""
        with self._lock:
            session = self._sessions.get(session_id.strip() if isinstance(session_id, str) else "")
            if session is not None and session["pending"]:
                raise RuntimeError("demonstration captures are still pending")
            samples = tuple(session["samples"]) if session else ()
        if not samples:
            raise ValueError(f"No recorded clicks found for session {session_id!r}")

        macro_steps: list[dict[str, Any]] = []
        for sample in samples:
            params: dict[str, Any] = {
                "hwnd": sample.hwnd,
                "button": sample.button,
                "x": sample.x,
                "y": sample.y,
            }
            if sample.label:
                params["label"] = sample.label
            if sample.uia_node_id is not None:
                params["node_id"] = sample.uia_node_id
                params["uia_role"] = sample.uia_role
                params["uia_name"] = sample.uia_name
                if sample.uia_rect is not None:
                    params["uia_rect"] = list(sample.uia_rect)
            if sample.anchor_id is not None:
                params["anchor_id"] = sample.anchor_id

            target = (
                sample.uia_name
                or sample.uia_node_id
                or sample.anchor_id
                or sample.label
                or f"point:{sample.x},{sample.y}"
            )
            macro_steps.append(
                {
                    "domain": domain,
                    "operation": "invoke" if (prefer_uia_invoke and sample.button.lower() == "left"
                        and sample.uia_node_id is not None and sample.uia_actionable
                        and "Invoke" in sample.uia_patterns and not sample.is_password) else "click",
                    "target": target,
                    "params": params,
                }
            )

        with self._lock:
            if (self._sessions.get(session_id.strip()) is not session
                    or session["pending"] or tuple(session["samples"]) != samples):
                raise RuntimeError("demonstration changed during compilation")
            skill = self._compiler.compile_action_macro(
                name=name,
                domain=domain,
                trigger_pattern=trigger_pattern,
                intents=macro_steps,
                stage_candidate=stage_candidate,
            )
            session["compiled"] = True
            return skill


__all__ = [
    "DemoClickSample",
    "DemonstrationRecorder",
]
