"""Zero-dependency pyramid + sparse-pruning ZNCC patch matcher and anchor catalog."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.core import resolve_jizai_home
from jizaihou.vision.png_codec import decode_png_to_rgba

_ALPHA_VISIBLE_THRESHOLD = 32
_REFINE_RADIUS_PX = 6
_PYRAMID_MIN_HAY_EDGE = 160
_PYRAMID_MIN_HAY_AREA = 25_000
_PYRAMID_MIN_NEEDLE_EDGE = 10
_PYRAMID_MIN_VALID_PIXELS = 12
_SAFE_CHAR_RE = re.compile(r"[a-z0-9-]")


def _validate_anchor_id(anchor_id: str) -> str:
    if not isinstance(anchor_id, str) or not anchor_id.strip():
        raise ValueError("anchor_id must be a non-empty string")
    cleaned = anchor_id.strip()
    if len(cleaned) > 128:
        raise ValueError("anchor_id must be at most 128 characters")
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned or "\x00" in cleaned:
        raise ValueError(f"Unsafe anchor_id: {anchor_id!r}")
    return cleaned


def _anchor_file_stem(anchor_id: str) -> str:
    """Encode an anchor_id into a deterministic, collision-free cross-platform file stem."""
    parts: list[str] = []
    for ch in anchor_id:
        if _SAFE_CHAR_RE.fullmatch(ch):
            parts.append(ch)
        else:
            parts.append(f"_u{ord(ch):04x}_")
    # '~' cannot occur in legacy stems and also avoids Windows device names.
    return "~" + "".join(parts)


def _validate_threshold(threshold: float) -> float:
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise TypeError("threshold must be a float in (0.0, 1.0]")
    value = float(threshold)
    if not math.isfinite(value) or value <= 0.0 or value > 1.0:
        raise ValueError(f"threshold must be in (0.0, 1.0], got {threshold!r}")
    return value


def _validate_offset(offset: tuple[int, int]) -> tuple[int, int]:
    if not isinstance(offset, (tuple, list)) or len(offset) != 2:
        raise ValueError("offset must be a 2-tuple (dx, dy)")
    dx, dy = offset
    if isinstance(dx, bool) or isinstance(dy, bool):
        raise TypeError("offset values must be integers")
    return (int(dx), int(dy))


def _validate_roi_hint(
    roi_hint: tuple[int, int, int, int] | None,
) -> tuple[int, int, int, int] | None:
    if roi_hint is None:
        return None
    if not isinstance(roi_hint, (tuple, list)) or len(roi_hint) != 4:
        raise ValueError("roi_hint must be None or a 4-tuple (x, y, w, h)")
    rx, ry, rw, rh = roi_hint
    if any(isinstance(v, bool) for v in (rx, ry, rw, rh)):
        raise TypeError("roi_hint values must be integers")
    rx_i, ry_i, rw_i, rh_i = int(rx), int(ry), int(rw), int(rh)
    if rw_i <= 0 or rh_i <= 0:
        raise ValueError(f"roi_hint width and height must be positive, got {roi_hint!r}")
    return (rx_i, ry_i, rw_i, rh_i)


@dataclass(frozen=True, slots=True)
class PatchMatchResult:
    """Result of matching a template patch within a haystack RGBA frame."""

    found: bool
    score: float
    x: int
    y: int
    top_left: tuple[int, int]
    size: tuple[int, int]
    scale: float = 1.0


@dataclass(frozen=True, slots=True)
class AnchorSpec:
    """Registered visual anchor specification backed by raw PNG bytes."""

    anchor_id: str
    width: int
    height: int
    png_bytes: bytes
    threshold: float = 0.88
    offset: tuple[int, int] = (0, 0)
    roi_hint: tuple[int, int, int, int] | None = None

    def __post_init__(self) -> None:
        cleaned_id = _validate_anchor_id(self.anchor_id)
        if isinstance(self.width, bool) or not isinstance(self.width, int) or self.width <= 0:
            raise ValueError("width must be a positive integer")
        if isinstance(self.height, bool) or not isinstance(self.height, int) or self.height <= 0:
            raise ValueError("height must be a positive integer")
        if not isinstance(self.png_bytes, (bytes, bytearray, memoryview)):
            raise TypeError("png_bytes must be a bytes-like object")
        object.__setattr__(self, "anchor_id", cleaned_id)
        object.__setattr__(self, "png_bytes", bytes(self.png_bytes))
        object.__setattr__(self, "threshold", _validate_threshold(self.threshold))
        object.__setattr__(self, "offset", _validate_offset(self.offset))
        object.__setattr__(self, "roi_hint", _validate_roi_hint(self.roi_hint))

    def to_frame(self) -> RgbaFrame:
        """Decode the anchor's PNG payload into an ``RgbaFrame``."""
        return decode_png_to_rgba(self.png_bytes)


class AnchorCatalog:
    """Persistent directory-backed catalog of visual anchor PNG templates.

    Defaults to ``<jizai_home>/anchors/`` when ``anchor_dir`` is omitted.
    """

    def __init__(self, anchor_dir: str | Path | None = None) -> None:
        self._dir: Path = (
            Path(anchor_dir) if anchor_dir is not None else (resolve_jizai_home() / "anchors")
        )
        self._cache: dict[str, AnchorSpec] = {}
        self._load_existing()

    @property
    def anchor_dir(self) -> Path:
        return self._dir

    def _meta_path(self, anchor_id: str) -> Path:
        return self._dir / f"{_anchor_file_stem(anchor_id)}.json"

    def _png_path(self, anchor_id: str) -> Path:
        return self._dir / f"{_anchor_file_stem(anchor_id)}.png"

    def _load_meta_file(self, meta_path: Path) -> AnchorSpec | None:
        try:
            payload = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(payload, dict):
            return None
        anchor_id = payload.get("anchor_id")
        png_file = payload.get("png_file")
        if not isinstance(anchor_id, str) or not isinstance(png_file, str):
            return None
        png_path = self._dir / Path(png_file).name
        if not png_path.is_file():
            return None
        png_bytes = png_path.read_bytes()
        raw_roi = payload.get("roi_hint")
        roi_hint = (
            (int(raw_roi[0]), int(raw_roi[1]), int(raw_roi[2]), int(raw_roi[3]))
            if isinstance(raw_roi, list) and len(raw_roi) == 4
            else None
        )
        raw_offset = payload.get("offset", [0, 0])
        offset = (
            (int(raw_offset[0]), int(raw_offset[1]))
            if isinstance(raw_offset, list) and len(raw_offset) == 2
            else (0, 0)
        )
        return AnchorSpec(
            anchor_id=anchor_id,
            width=int(payload["width"]),
            height=int(payload["height"]),
            png_bytes=png_bytes,
            threshold=float(payload.get("threshold", 0.88)),
            offset=offset,
            roi_hint=roi_hint,
        )

    def _load_existing(self) -> None:
        if not self._dir.is_dir():
            return
        for meta_path in sorted(self._dir.glob("*.json")):
            spec = self._load_meta_file(meta_path)
            if spec is not None:
                self._cache[spec.anchor_id] = spec

    def register_bytes(
        self,
        anchor_id: str,
        png_bytes: bytes,
        *,
        threshold: float = 0.88,
        offset: tuple[int, int] = (0, 0),
        roi_hint: tuple[int, int, int, int] | None = None,
    ) -> AnchorSpec:
        """Validate, decode, persist, and register an anchor from PNG bytes."""
        cleaned_id = _validate_anchor_id(anchor_id)
        frame = decode_png_to_rgba(png_bytes)
        spec = AnchorSpec(
            anchor_id=cleaned_id,
            width=frame.width,
            height=frame.height,
            png_bytes=bytes(png_bytes),
            threshold=threshold,
            offset=offset,
            roi_hint=roi_hint,
        )
        self._dir.mkdir(parents=True, exist_ok=True)
        png_path = self._png_path(cleaned_id)
        meta_path = self._meta_path(cleaned_id)

        png_tmp = png_path.with_suffix(".png.tmp")
        png_tmp.write_bytes(spec.png_bytes)
        png_tmp.replace(png_path)

        meta_payload = {
            "anchor_id": spec.anchor_id,
            "width": spec.width,
            "height": spec.height,
            "threshold": spec.threshold,
            "offset": [spec.offset[0], spec.offset[1]],
            "roi_hint": list(spec.roi_hint) if spec.roi_hint is not None else None,
            "png_file": png_path.name,
        }
        meta_tmp = meta_path.with_suffix(".json.tmp")
        meta_tmp.write_text(
            json.dumps(meta_payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        meta_tmp.replace(meta_path)

        self._cache[spec.anchor_id] = spec
        return spec

    def register_file(
        self,
        anchor_id: str,
        file_path: str | Path,
        *,
        threshold: float = 0.88,
        offset: tuple[int, int] = (0, 0),
        roi_hint: tuple[int, int, int, int] | None = None,
    ) -> AnchorSpec:
        """Read a PNG file from disk and register it in the catalog."""
        raw = Path(file_path).read_bytes()
        return self.register_bytes(
            anchor_id,
            raw,
            threshold=threshold,
            offset=offset,
            roi_hint=roi_hint,
        )

    def get(self, anchor_id: str) -> AnchorSpec:
        """Retrieve a registered anchor by ID, reloading from disk if needed."""
        cleaned_id = _validate_anchor_id(anchor_id)
        spec = self._cache.get(cleaned_id)
        if spec is not None:
            return spec
        meta_path = self._meta_path(cleaned_id)
        if meta_path.is_file():
            loaded = self._load_meta_file(meta_path)
            if loaded is not None:
                self._cache[loaded.anchor_id] = loaded
                return loaded
        raise KeyError(f"Anchor {cleaned_id!r} not found in catalog")

    def list_anchors(self) -> list[AnchorSpec]:
        """Return all registered anchors sorted by ``anchor_id``."""
        self._load_existing()
        return [self._cache[key] for key in sorted(self._cache)]


def _extract_luma(rgba: bytes) -> bytes:
    """Convert packed 8-bit RGBA bytes into 8-bit BT.601 luma bytes."""
    return bytes(
        (77 * r + 150 * g + 29 * b) >> 8
        for r, g, b in zip(rgba[0::4], rgba[1::4], rgba[2::4])
    )


def _extract_luma_and_alpha(frame: RgbaFrame) -> tuple[bytes, bytes]:
    rgba = frame.rgba_bytes
    return _extract_luma(rgba), rgba[3::4]


def _downsample_luma_2x(luma: bytes, width: int, height: int) -> tuple[bytes, int, int]:
    """Downsample an 8-bit luma plane by 2x using a 2x2 box filter."""
    dw = width // 2
    dh = height // 2
    out = bytearray(dw * dh)
    row_span = dw * 2
    dst = 0
    for y in range(dh):
        r0 = (y * 2) * width
        r1 = r0 + width
        row_bytes = bytes(
            (p0 + p1 + p2 + p3 + 2) >> 2
            for p0, p1, p2, p3 in zip(
                luma[r0 : r0 + row_span : 2],
                luma[r0 + 1 : r0 + row_span : 2],
                luma[r1 : r1 + row_span : 2],
                luma[r1 + 1 : r1 + row_span : 2],
            )
        )
        out[dst : dst + dw] = row_bytes
        dst += dw
    return bytes(out), dw, dh


def _downsample_luma_alpha_2x(
    luma: bytes,
    alpha: bytes,
    width: int,
    height: int,
) -> tuple[bytes, bytes, int, int]:
    """Downsample luma and alpha planes by 2x without bleeding transparent edges."""
    dw = width // 2
    dh = height // 2
    out_luma = bytearray(dw * dh)
    out_alpha = bytearray(dw * dh)
    dst = 0
    for y in range(dh):
        r0 = (y * 2) * width
        r1 = r0 + width
        for x in range(dw):
            i0 = r0 + x * 2
            i1 = i0 + 1
            i2 = r1 + x * 2
            i3 = i2 + 1
            a0, a1, a2, a3 = alpha[i0], alpha[i1], alpha[i2], alpha[i3]
            a_avg = (a0 + a1 + a2 + a3 + 2) >> 2
            if a_avg > _ALPHA_VISIBLE_THRESHOLD:
                weighted_l = 0
                a_sum = 0
                if a0 > _ALPHA_VISIBLE_THRESHOLD:
                    weighted_l += luma[i0] * a0
                    a_sum += a0
                if a1 > _ALPHA_VISIBLE_THRESHOLD:
                    weighted_l += luma[i1] * a1
                    a_sum += a1
                if a2 > _ALPHA_VISIBLE_THRESHOLD:
                    weighted_l += luma[i2] * a2
                    a_sum += a2
                if a3 > _ALPHA_VISIBLE_THRESHOLD:
                    weighted_l += luma[i3] * a3
                    a_sum += a3
                if a_sum > 0:
                    out_luma[dst] = (weighted_l + (a_sum >> 1)) // a_sum
                    out_alpha[dst] = a_avg
            dst += 1
    return bytes(out_luma), bytes(out_alpha), dw, dh


def _scale_luma_alpha(
    luma: bytes,
    alpha: bytes,
    width: int,
    height: int,
    scale: float,
) -> tuple[bytes, bytes, int, int]:
    """Scale luma + alpha planes using alpha-weighted bilinear interpolation."""
    sw = max(1, round(width * scale))
    sh = max(1, round(height * scale))
    if sw == width and sh == height:
        return luma, alpha, width, height

    out_luma = bytearray(sw * sh)
    out_alpha = bytearray(sw * sh)
    inv_x = width / sw
    inv_y = height / sh
    max_x = width - 1
    max_y = height - 1

    x_samples: list[tuple[int, int, float, float]] = []
    for x in range(sw):
        sx = (x + 0.5) * inv_x - 0.5
        if sx < 0.0:
            sx = 0.0
        elif sx > max_x:
            sx = float(max_x)
        x0 = int(sx)
        x1 = x0 + 1 if x0 < max_x else max_x
        fx = sx - x0
        x_samples.append((x0, x1, 1.0 - fx, fx))

    dst = 0
    for y in range(sh):
        sy = (y + 0.5) * inv_y - 0.5
        if sy < 0.0:
            sy = 0.0
        elif sy > max_y:
            sy = float(max_y)
        y0 = int(sy)
        y1 = y0 + 1 if y0 < max_y else max_y
        fy = sy - y0
        wy0 = 1.0 - fy
        wy1 = fy
        row0 = y0 * width
        row1 = y1 * width

        for x0, x1, wx0, wx1 in x_samples:
            w00 = wx0 * wy0
            w10 = wx1 * wy0
            w01 = wx0 * wy1
            w11 = wx1 * wy1

            i00 = row0 + x0
            i10 = row0 + x1
            i01 = row1 + x0
            i11 = row1 + x1

            a00, a10, a01, a11 = alpha[i00], alpha[i10], alpha[i01], alpha[i11]
            a_val = w00 * a00 + w10 * a10 + w01 * a01 + w11 * a11
            a_int = int(round(a_val))
            if a_int > 255:
                a_int = 255
            out_alpha[dst] = a_int

            if a_val > 1e-6:
                aw00 = w00 * a00
                aw10 = w10 * a10
                aw01 = w01 * a01
                aw11 = w11 * a11
                l_val = (
                    aw00 * luma[i00]
                    + aw10 * luma[i10]
                    + aw01 * luma[i01]
                    + aw11 * luma[i11]
                ) / a_val
                l_int = int(round(l_val))
                if l_int < 0:
                    l_int = 0
                elif l_int > 255:
                    l_int = 255
                out_luma[dst] = l_int
            dst += 1

    return bytes(out_luma), bytes(out_alpha), sw, sh


@dataclass(frozen=True, slots=True)
class _SampleSet:
    """Normalized zero-mean unit-norm template sample subset."""

    coords: tuple[tuple[int, int], ...]
    weights: tuple[float, ...]
    count: int
    inv_count: float


@dataclass(frozen=True, slots=True)
class _PreparedTemplate:
    width: int
    height: int
    valid_count: int
    is_flat: bool
    flat_luma: float
    flat_coords: tuple[tuple[int, int], ...]
    stage1: _SampleSet | None
    stage2: _SampleSet | None
    full: _SampleSet | None


def _build_sample_set(points: Sequence[tuple[int, int, int]]) -> _SampleSet | None:
    count = len(points)
    if count < 2:
        return None
    inv_count = 1.0 / count
    mean = sum(p[2] for p in points) * inv_count
    diffs = [p[2] - mean for p in points]
    sq_sum = sum(d * d for d in diffs)
    if sq_sum <= 1e-9:
        return None
    inv_norm = 1.0 / math.sqrt(sq_sum)
    coords = tuple((p[0], p[1]) for p in points)
    weights = tuple(d * inv_norm for d in diffs)
    return _SampleSet(coords=coords, weights=weights, count=count, inv_count=inv_count)


def _prepare_template(luma: bytes, alpha: bytes, width: int, height: int) -> _PreparedTemplate:
    valid_points: list[tuple[int, int, int]] = []
    valid_grid = bytearray(width * height)
    for y in range(height):
        row = y * width
        for x in range(width):
            idx = row + x
            if alpha[idx] > _ALPHA_VISIBLE_THRESHOLD:
                valid_grid[idx] = 1
                valid_points.append((x, y, luma[idx]))

    valid_count = len(valid_points)
    if valid_count == 0:
        return _PreparedTemplate(
            width=width,
            height=height,
            valid_count=0,
            is_flat=True,
            flat_luma=0.0,
            flat_coords=(),
            stage1=None,
            stage2=None,
            full=None,
        )

    mean_t = sum(p[2] for p in valid_points) / valid_count
    var_t = sum((p[2] - mean_t) ** 2 for p in valid_points)
    if var_t <= 1e-6 or valid_count < 2:
        # Uniform-intensity template: fall back to normalized absolute difference.
        step = max(1, valid_count // 64)
        flat_coords = tuple((p[0], p[1]) for p in valid_points[::step])
        return _PreparedTemplate(
            width=width,
            height=height,
            valid_count=valid_count,
            is_flat=True,
            flat_luma=mean_t,
            flat_coords=flat_coords,
            stage1=None,
            stage2=None,
            full=None,
        )

    # Score every valid pixel by deviation from template mean + local 4-neighbor gradient.
    bright_scored: list[tuple[float, tuple[int, int, int]]] = []
    dark_scored: list[tuple[float, tuple[int, int, int]]] = []
    for x, y, v in valid_points:
        grad = 0
        neighbors = 0
        idx = y * width + x
        if x > 0 and valid_grid[idx - 1]:
            grad += abs(v - luma[idx - 1])
            neighbors += 1
        if x + 1 < width and valid_grid[idx + 1]:
            grad += abs(v - luma[idx + 1])
            neighbors += 1
        if y > 0 and valid_grid[idx - width]:
            grad += abs(v - luma[idx - width])
            neighbors += 1
        if y + 1 < height and valid_grid[idx + width]:
            grad += abs(v - luma[idx + width])
            neighbors += 1
        local_grad = (grad / neighbors) if neighbors else 0.0
        contrast = abs(v - mean_t) + 0.75 * local_grad
        if v >= mean_t:
            bright_scored.append((contrast, (x, y, v)))
        else:
            dark_scored.append((contrast, (x, y, v)))

    bright_scored.sort(key=lambda item: item[0], reverse=True)
    dark_scored.sort(key=lambda item: item[0], reverse=True)

    # Interleave bright and dark high-contrast points so sparse subsets preserve strong variance.
    interleaved: list[tuple[int, int, int]] = []
    bi = 0
    di = 0
    nb = len(bright_scored)
    nd = len(dark_scored)
    while bi < nb or di < nd:
        if bi < nb:
            interleaved.append(bright_scored[bi][1])
            bi += 1
        if di < nd:
            interleaved.append(dark_scored[di][1])
            di += 1

    full_set = _build_sample_set(valid_points)
    stage1_k = min(16, valid_count)
    stage2_k = min(48, valid_count)
    stage1_set = _build_sample_set(interleaved[:stage1_k]) if valid_count > stage1_k else full_set
    stage2_set = _build_sample_set(interleaved[:stage2_k]) if valid_count > stage2_k else full_set

    return _PreparedTemplate(
        width=width,
        height=height,
        valid_count=valid_count,
        is_flat=False,
        flat_luma=mean_t,
        flat_coords=(),
        stage1=stage1_set or full_set,
        stage2=stage2_set or full_set,
        full=full_set,
    )


def _bind_sample_set(sample_set: _SampleSet, hay_width: int) -> tuple[tuple[int, float], ...]:
    return tuple((y * hay_width + x, w) for (x, y), w in zip(sample_set.coords, sample_set.weights))


def _eval_zncc(
    hay_luma: bytes,
    base: int,
    bound_pairs: tuple[tuple[int, float], ...],
    inv_count: float,
) -> float:
    s_i = 0
    s_i2 = 0
    dot = 0.0
    for off, w in bound_pairs:
        v = hay_luma[base + off]
        s_i += v
        s_i2 += v * v
        dot += v * w
    denom_sq = s_i2 - (s_i * s_i) * inv_count
    if denom_sq <= 1e-9:
        return 0.0
    score = dot / math.sqrt(denom_sq)
    if score > 1.0:
        return 1.0
    if score < -1.0:
        return -1.0
    return score


def _eval_zncc_cutoff(
    hay_luma: bytes,
    base: int,
    bound_pairs: tuple[tuple[int, float], ...],
    inv_count: float,
    cutoff: float,
) -> float | None:
    """Fast ZNCC check avoiding ``math.sqrt`` when score cannot reach ``cutoff``."""
    s_i = 0
    s_i2 = 0
    dot = 0.0
    for off, w in bound_pairs:
        v = hay_luma[base + off]
        s_i += v
        s_i2 += v * v
        dot += v * w
    if cutoff > 0.0 and dot <= 0.0:
        return None
    denom_sq = s_i2 - (s_i * s_i) * inv_count
    if denom_sq <= 1e-9:
        return None
    if cutoff > 0.0 and dot * dot < cutoff * cutoff * denom_sq:
        return None
    score = dot / math.sqrt(denom_sq)
    if score < cutoff:
        return None
    if score > 1.0:
        return 1.0
    return score


def _eval_flat_score(
    hay_luma: bytes,
    base: int,
    bound_offsets: tuple[int, ...],
    flat_luma: float,
) -> float:
    if not bound_offsets:
        return 0.0
    err = 0.0
    for off in bound_offsets:
        diff = hay_luma[base + off] - flat_luma
        err += -diff if diff < 0.0 else diff
    score = 1.0 - (err / (len(bound_offsets) * 255.0))
    return max(0.0, min(1.0, score))


def _select_top_k_nms(
    candidates: list[tuple[float, int, int]],
    *,
    max_keep: int,
    radius: int,
) -> list[tuple[float, int, int]]:
    """Select top-K spatially separated candidates via non-maximum suppression."""
    if not candidates:
        return []
    candidates.sort(key=lambda item: item[0], reverse=True)
    selected: list[tuple[float, int, int]] = []
    r_sq = radius * radius
    for score, x, y in candidates:
        too_close = False
        for _, sx, sy in selected:
            dx = x - sx
            dy = y - sy
            if dx * dx + dy * dy <= r_sq:
                too_close = True
                break
        if not too_close:
            selected.append((score, x, y))
            if len(selected) >= max_keep:
                break
    return selected


def _scan_level_full(
    hay_luma: bytes,
    hay_w: int,
    hay_h: int,
    tpl: _PreparedTemplate,
    *,
    stage1_cutoff: float,
    max_candidates: int,
) -> list[tuple[float, int, int]]:
    max_x = hay_w - tpl.width
    max_y = hay_h - tpl.height
    if max_x < 0 or max_y < 0 or tpl.valid_count == 0:
        return []

    if tpl.is_flat:
        bound_offsets = tuple(y * hay_w + x for x, y in tpl.flat_coords)
        best_list: list[tuple[float, int, int]] = []
        best_any = (-2.0, 0, 0)
        for y in range(max_y + 1):
            row_base = y * hay_w
            for x in range(max_x + 1):
                score = _eval_flat_score(hay_luma, row_base + x, bound_offsets, tpl.flat_luma)
                if score > best_any[0]:
                    best_any = (score, x, y)
                if score >= stage1_cutoff:
                    best_list.append((score, x, y))
        if not best_list and best_any[0] > -1.5:
            best_list.append(best_any)
        nms_radius = max(2, min(tpl.width, tpl.height) // 3)
        return _select_top_k_nms(best_list, max_keep=max_candidates, radius=nms_radius)

    assert tpl.stage1 is not None and tpl.stage2 is not None and tpl.full is not None
    b1 = _bind_sample_set(tpl.stage1, hay_w)
    inv1 = tpl.stage1.inv_count
    use_stage2 = tpl.stage2 is not tpl.stage1 and tpl.stage2 is not tpl.full
    b2 = _bind_sample_set(tpl.stage2, hay_w) if use_stage2 else ()
    inv2 = tpl.stage2.inv_count
    same_full_as_s1 = tpl.full is tpl.stage1
    bfull = b1 if same_full_as_s1 else _bind_sample_set(tpl.full, hay_w)
    inv_full = tpl.full.inv_count

    stage2_cutoff = max(0.20, stage1_cutoff)
    hits: list[tuple[float, int, int]] = []
    fallback_best = (-2.0, 0, 0)

    for y in range(max_y + 1):
        row_base = y * hay_w
        for x in range(max_x + 1):
            base = row_base + x
            s1 = _eval_zncc_cutoff(hay_luma, base, b1, inv1, stage1_cutoff)
            if s1 is None:
                continue
            if use_stage2:
                s2 = _eval_zncc_cutoff(hay_luma, base, b2, inv2, stage2_cutoff)
                if s2 is None:
                    continue
            score = s1 if same_full_as_s1 else _eval_zncc(hay_luma, base, bfull, inv_full)
            if score > fallback_best[0]:
                fallback_best = (score, x, y)
            hits.append((score, x, y))

    if not hits:
        # Perform a coarse stride fallback so callers still receive a realistic best score.
        stride_x = max(1, (max_x + 1) // 16)
        stride_y = max(1, (max_y + 1) // 16)
        for y in range(0, max_y + 1, stride_y):
            row_base = y * hay_w
            for x in range(0, max_x + 1, stride_x):
                score = _eval_zncc(hay_luma, row_base + x, bfull, inv_full)
                if score > fallback_best[0]:
                    fallback_best = (score, x, y)
        if fallback_best[0] > -1.5:
            hits.append(fallback_best)

    nms_radius = max(2, min(tpl.width, tpl.height) // 3)
    return _select_top_k_nms(hits, max_keep=max_candidates, radius=nms_radius)


def _refine_around_candidates(
    hay_luma: bytes,
    hay_w: int,
    hay_h: int,
    tpl: _PreparedTemplate,
    centers: Sequence[tuple[int, int]],
    *,
    radius: int,
    max_candidates: int,
) -> list[tuple[float, int, int]]:
    max_x = hay_w - tpl.width
    max_y = hay_h - tpl.height
    if max_x < 0 or max_y < 0 or tpl.valid_count == 0 or not centers:
        return []

    visited: set[int] = set()
    scored: list[tuple[float, int, int]] = []

    if tpl.is_flat:
        bound_offsets = tuple(y * hay_w + x for x, y in tpl.flat_coords)
        for cx, cy in centers:
            x0 = max(0, cx - radius)
            x1 = min(max_x, cx + radius)
            y0 = max(0, cy - radius)
            y1 = min(max_y, cy + radius)
            for y in range(y0, y1 + 1):
                row_base = y * hay_w
                for x in range(x0, x1 + 1):
                    base = row_base + x
                    if base in visited:
                        continue
                    visited.add(base)
                    score = _eval_flat_score(hay_luma, base, bound_offsets, tpl.flat_luma)
                    scored.append((score, x, y))
        nms_radius = max(2, min(tpl.width, tpl.height) // 3)
        return _select_top_k_nms(scored, max_keep=max_candidates, radius=nms_radius)

    assert tpl.stage1 is not None and tpl.full is not None
    b1 = _bind_sample_set(tpl.stage1, hay_w)
    inv1 = tpl.stage1.inv_count
    same_full_as_s1 = tpl.full is tpl.stage1
    bfull = b1 if same_full_as_s1 else _bind_sample_set(tpl.full, hay_w)
    inv_full = tpl.full.inv_count

    best_so_far = -2.0
    for cx, cy in centers:
        x0 = max(0, cx - radius)
        x1 = min(max_x, cx + radius)
        y0 = max(0, cy - radius)
        y1 = min(max_y, cy + radius)
        for y in range(y0, y1 + 1):
            row_base = y * hay_w
            for x in range(x0, x1 + 1):
                base = row_base + x
                if base in visited:
                    continue
                visited.add(base)
                if not same_full_as_s1 and best_so_far > 0.45:
                    s1 = _eval_zncc_cutoff(hay_luma, base, b1, inv1, best_so_far - 0.35)
                    if s1 is None:
                        continue
                score = _eval_zncc(hay_luma, base, bfull, inv_full)
                if score > best_so_far:
                    best_so_far = score
                scored.append((score, x, y))

    nms_radius = max(2, min(tpl.width, tpl.height) // 3)
    return _select_top_k_nms(scored, max_keep=max_candidates, radius=nms_radius)


class PatchTemplateMatcher:
    """Fast pure-Python template matcher using pyramid coarse search + sparse ZNCC pruning."""

    def __init__(self, *, refine_radius: int = _REFINE_RADIUS_PX) -> None:
        if isinstance(refine_radius, bool) or not isinstance(refine_radius, int) or refine_radius < 1:
            raise ValueError("refine_radius must be a positive integer")
        self._refine_radius = refine_radius

    def _match_single_scale(
        self,
        hay_luma: bytes,
        hay_w: int,
        hay_h: int,
        needle_luma: bytes,
        needle_alpha: bytes,
        needle_w: int,
        needle_h: int,
        *,
        threshold: float,
    ) -> tuple[float, int, int]:
        if needle_w > hay_w or needle_h > hay_h:
            return (-1.0, 0, 0)

        # Build pyramid levels when haystack is large enough and template remains informative.
        levels: list[tuple[bytes, int, int, _PreparedTemplate]] = []
        base_tpl = _prepare_template(needle_luma, needle_alpha, needle_w, needle_h)
        if base_tpl.valid_count == 0:
            return (0.0, 0, 0)
        levels.append((hay_luma, hay_w, hay_h, base_tpl))

        cur_hl, cur_hw, cur_hh = hay_luma, hay_w, hay_h
        cur_nl, cur_na, cur_nw, cur_nh = needle_luma, needle_alpha, needle_w, needle_h

        for _ in range(2):  # Up to 2 pyramid downsamples (2x, 4x)
            if (
                max(cur_hw, cur_hh) < _PYRAMID_MIN_HAY_EDGE
                and cur_hw * cur_hh < _PYRAMID_MIN_HAY_AREA
            ):
                break
            if cur_nw < _PYRAMID_MIN_NEEDLE_EDGE or cur_nh < _PYRAMID_MIN_NEEDLE_EDGE:
                break
            next_nl, next_na, next_nw, next_nh = _downsample_luma_alpha_2x(
                cur_nl, cur_na, cur_nw, cur_nh
            )
            next_tpl = _prepare_template(next_nl, next_na, next_nw, next_nh)
            if next_tpl.valid_count < _PYRAMID_MIN_VALID_PIXELS:
                break
            next_hl, next_hw, next_hh = _downsample_luma_2x(cur_hl, cur_hw, cur_hh)
            if next_nw > next_hw or next_nh > next_hh:
                break
            levels.append((next_hl, next_hw, next_hh, next_tpl))
            cur_hl, cur_hw, cur_hh = next_hl, next_hw, next_hh
            cur_nl, cur_na, cur_nw, cur_nh = next_nl, next_na, next_nw, next_nh

        top_hl, top_hw, top_hh, top_tpl = levels[-1]
        stage1_cutoff = max(0.25, threshold - 0.45)
        top_candidates = _scan_level_full(
            top_hl,
            top_hw,
            top_hh,
            top_tpl,
            stage1_cutoff=stage1_cutoff,
            max_candidates=12 if len(levels) > 1 else 1,
        )
        if not top_candidates:
            return (0.0, 0, 0)

        candidates = top_candidates
        for lvl_idx in range(len(levels) - 2, -1, -1):
            lvl_hl, lvl_hw, lvl_hh, lvl_tpl = levels[lvl_idx]
            centers = [(cx * 2, cy * 2) for _, cx, cy in candidates]
            radius = self._refine_radius if lvl_idx == 0 else max(4, self._refine_radius)
            keep = 1 if lvl_idx == 0 else 8
            candidates = _refine_around_candidates(
                lvl_hl,
                lvl_hw,
                lvl_hh,
                lvl_tpl,
                centers,
                radius=radius,
                max_candidates=keep,
            )
            if not candidates:
                return (0.0, 0, 0)

        best_score, best_x, best_y = candidates[0]
        return (best_score, best_x, best_y)

    def locate_patch(
        self,
        haystack: RgbaFrame,
        needle: RgbaFrame,
        *,
        threshold: float = 0.88,
        roi: tuple[int, int, int, int] | None = None,
        scales: Sequence[float] = (1.0,),
        offset: tuple[int, int] = (0, 0),
    ) -> PatchMatchResult:
        """Locate ``needle`` inside ``haystack`` using multi-scale pyramid ZNCC."""
        thresh = _validate_threshold(threshold)
        dx_off, dy_off = _validate_offset(offset)
        scale_list = tuple(float(s) for s in scales)
        if not scale_list:
            raise ValueError("scales must be a non-empty sequence of positive floats")
        for s in scale_list:
            if not math.isfinite(s) or s <= 0.0:
                raise ValueError(f"Each scale must be a positive finite float, got {s!r}")

        origin_x = 0
        origin_y = 0
        search_frame = haystack
        if roi is not None:
            rx, ry, rw, rh = _validate_roi_hint(roi) or (0, 0, 0, 0)
            origin_x = max(0, min(haystack.width, rx))
            origin_y = max(0, min(haystack.height, ry))
            search_frame = haystack.crop_roi((rx, ry, rw, rh))

        hay_luma = _extract_luma(search_frame.rgba_bytes)
        needle_luma, needle_alpha = _extract_luma_and_alpha(needle)

        best_score = -2.0
        best_tl = (0, 0)
        best_size = (needle.width, needle.height)
        best_scale = scale_list[0]

        for scale in scale_list:
            if abs(scale - 1.0) <= 1e-6:
                s_luma, s_alpha, s_w, s_h = needle_luma, needle_alpha, needle.width, needle.height
            else:
                s_luma, s_alpha, s_w, s_h = _scale_luma_alpha(
                    needle_luma,
                    needle_alpha,
                    needle.width,
                    needle.height,
                    scale,
                )
            if s_w > search_frame.width or s_h > search_frame.height:
                continue

            score, local_x, local_y = self._match_single_scale(
                hay_luma,
                search_frame.width,
                search_frame.height,
                s_luma,
                s_alpha,
                s_w,
                s_h,
                threshold=thresh,
            )
            if score > best_score:
                best_score = score
                best_tl = (origin_x + local_x, origin_y + local_y)
                best_size = (s_w, s_h)
                best_scale = scale

        if best_score < -1.5:
            return PatchMatchResult(
                found=False,
                score=0.0,
                x=0,
                y=0,
                top_left=(0, 0),
                size=(needle.width, needle.height),
                scale=best_scale,
            )

        found = best_score >= thresh
        if found:
            center_x = best_tl[0] + best_size[0] // 2 + dx_off
            center_y = best_tl[1] + best_size[1] // 2 + dy_off
            return PatchMatchResult(
                found=True,
                score=best_score,
                x=center_x,
                y=center_y,
                top_left=best_tl,
                size=best_size,
                scale=best_scale,
            )

        return PatchMatchResult(
            found=False,
            score=max(0.0, best_score),
            x=0,
            y=0,
            top_left=(0, 0),
            size=best_size,
            scale=best_scale,
        )


class PatchAnchorGrounder:
    """``VisualGrounder`` implementation backed by ``AnchorCatalog`` and ``PatchTemplateMatcher``."""

    def __init__(
        self,
        catalog: AnchorCatalog,
        matcher: PatchTemplateMatcher | None = None,
        *,
        scales: Sequence[float] = (1.0,),
    ) -> None:
        self._catalog = catalog
        self._matcher = matcher if matcher is not None else PatchTemplateMatcher()
        self._scales = tuple(float(s) for s in scales)
        if not self._scales or any(not math.isfinite(s) or s <= 0.0 for s in self._scales):
            raise ValueError("scales must be a non-empty sequence of positive finite floats")

    @property
    def catalog(self) -> AnchorCatalog:
        return self._catalog

    @property
    def matcher(self) -> PatchTemplateMatcher:
        return self._matcher

    def locate_detail(
        self,
        png_bytes: bytes,
        query: str,
        hwnd: int = 0,
        roi: tuple[int, int, int, int] | None = None,
    ) -> PatchMatchResult:
        """Locate the anchor named ``query`` and return the full ``PatchMatchResult``."""
        spec = self._catalog.get(query)
        haystack = decode_png_to_rgba(png_bytes)
        needle = spec.to_frame()
        effective_roi = roi if roi is not None else spec.roi_hint
        return self._matcher.locate_patch(
            haystack,
            needle,
            threshold=spec.threshold,
            roi=effective_roi,
            scales=self._scales,
            offset=spec.offset,
        )

    def locate(
        self,
        png_bytes: bytes,
        query: str,
        hwnd: int = 0,
        roi: tuple[int, int, int, int] | None = None,
    ) -> tuple[int, int]:
        """Locate ``query`` anchor inside ``png_bytes`` and return ``(x, y)`` or raise ``LookupError``."""
        spec = self._catalog.get(query)
        result = self.locate_detail(png_bytes=png_bytes, query=query, hwnd=hwnd, roi=roi)
        if not result.found:
            raise LookupError(
                f"Visual anchor {query!r} not found (hwnd={hwnd}, "
                f"score={result.score:.4f} < threshold={spec.threshold:.4f})"
            )
        return (result.x, result.y)


__all__ = [
    "AnchorCatalog",
    "AnchorSpec",
    "PatchAnchorGrounder",
    "PatchMatchResult",
    "PatchTemplateMatcher",
]
