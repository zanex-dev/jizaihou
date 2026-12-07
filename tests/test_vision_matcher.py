"""Unit tests for jizaihou.vision PNG codec, anchor catalog, and pyramid patch matcher."""

from __future__ import annotations

import os
import struct
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from unittest import mock

from jizaihou.channels.tier3_visual import RgbaFrame, VisualGrounder, encode_rgba_to_png
from jizaihou.core import ENV_HOME
from jizaihou.vision import (
    AnchorCatalog,
    AnchorSpec,
    PatchAnchorGrounder,
    PatchMatchResult,
    PatchTemplateMatcher,
    PngDecodeError,
    decode_png_to_rgba,
)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _encode_png_custom(
    *,
    width: int,
    height: int,
    color_type: int,
    raw_pixels: bytes,
    filter_modes: list[int],
    palette: bytes | None = None,
    trns: bytes | None = None,
    bit_depth: int = 8,
    interlace: int = 0,
) -> bytes:
    """Test-only stdlib PNG encoder supporting all 5 RFC 2083 scanline filters and color types."""
    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    bpp = bpp_map[color_type]
    stride = width * bpp
    assert len(raw_pixels) == height * stride

    filtered = bytearray()
    prev = bytes(stride)
    for row_idx in range(height):
        mode = filter_modes[row_idx % len(filter_modes)]
        curr = raw_pixels[row_idx * stride : (row_idx + 1) * stride]
        filtered.append(mode)
        if mode == 0:  # None
            filtered.extend(curr)
        elif mode == 1:  # Sub
            for i in range(stride):
                left = curr[i - bpp] if i >= bpp else 0
                filtered.append((curr[i] - left) & 0xFF)
        elif mode == 2:  # Up
            for i in range(stride):
                filtered.append((curr[i] - prev[i]) & 0xFF)
        elif mode == 3:  # Average
            for i in range(stride):
                left = curr[i - bpp] if i >= bpp else 0
                filtered.append((curr[i] - ((left + prev[i]) >> 1)) & 0xFF)
        elif mode == 4:  # Paeth
            for i in range(stride):
                left = curr[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                filtered.append((curr[i] - _paeth_predictor(left, up, up_left)) & 0xFF)
        else:
            raise ValueError(f"Unknown filter mode {mode}")
        prev = curr

    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, interlace)
    chunks = [_PNG_SIGNATURE, _png_chunk(b"IHDR", ihdr)]
    if palette is not None:
        chunks.append(_png_chunk(b"PLTE", palette))
    if trns is not None:
        chunks.append(_png_chunk(b"tRNS", trns))
    compressed = zlib.compress(bytes(filtered), level=6)
    # Split across two IDAT chunks to exercise multi-IDAT reassembly as well.
    mid = max(1, len(compressed) // 2)
    chunks.append(_png_chunk(b"IDAT", compressed[:mid]))
    chunks.append(_png_chunk(b"IDAT", compressed[mid:]))
    chunks.append(_png_chunk(b"IEND", b""))
    return b"".join(chunks)


def _make_textured_canvas(width: int, height: int, *, seed: int = 17) -> RgbaFrame:
    """Create a deterministic, non-repeating textured RGBA canvas."""
    buf = bytearray(width * height * 4)
    idx = 0
    for y in range(height):
        for x in range(width):
            r = (x * 5 + y * 3 + ((x ^ y) * 7) + seed) & 0xFF
            g = (x * 2 + y * 7 + (((x + 13) * (y + 5)) >> 4) + seed * 3) & 0xFF
            b = (x * 9 + y * 4 + ((x * 3 ^ (y * 5)) & 0x7F) + seed * 5) & 0xFF
            buf[idx] = 40 + (r % 170)
            buf[idx + 1] = 40 + (g % 170)
            buf[idx + 2] = 40 + (b % 170)
            buf[idx + 3] = 255
            idx += 4
    return RgbaFrame(width=width, height=height, rgba_bytes=bytes(buf))


def _make_icon_with_transparent_border(size: int = 28) -> RgbaFrame:
    """Create a distinctive high-contrast icon with a rounded transparent border."""
    buf = bytearray(size * size * 4)
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0
    radius_sq = (size * 0.44) ** 2
    idx = 0
    for y in range(size):
        for x in range(size):
            dx = x - cx
            dy = y - cy
            dist_sq = dx * dx + dy * dy
            if dist_sq > radius_sq:
                # Fully transparent or faintly semi-transparent outer margin (alpha <= 32).
                buf[idx] = 250
                buf[idx + 1] = 10
                buf[idx + 2] = 240
                buf[idx + 3] = 12 if (x + y) % 2 == 0 else 0
            else:
                # Distinct internal asymmetric glyph (cross + bright quadrant + dark corner).
                if abs(dx) < 2.2 or abs(dy) < 2.2:
                    r, g, b = 245, 245, 245
                elif dx < 0 and dy < 0:
                    r, g, b = 25, 35, 195
                elif dx > 0 and dy > 0:
                    r, g, b = 225, 95, 20
                else:
                    r, g, b = 30, 175, 80
                buf[idx] = r
                buf[idx + 1] = g
                buf[idx + 2] = b
                buf[idx + 3] = 255
            idx += 4
    return RgbaFrame(width=size, height=size, rgba_bytes=bytes(buf))


def _composite_icon(
    canvas: RgbaFrame,
    icon: RgbaFrame,
    *,
    top_left: tuple[int, int],
) -> RgbaFrame:
    """Alpha-blend ``icon`` onto a copy of ``canvas`` at ``top_left``."""
    out = bytearray(canvas.rgba_bytes)
    ox, oy = top_left
    for y in range(icon.height):
        dy = oy + y
        if dy < 0 or dy >= canvas.height:
            continue
        for x in range(icon.width):
            dx = ox + x
            if dx < 0 or dx >= canvas.width:
                continue
            si = (y * icon.width + x) * 4
            di = (dy * canvas.width + dx) * 4
            alpha = icon.rgba_bytes[si + 3]
            if alpha == 0:
                continue
            if alpha == 255:
                out[di : di + 4] = icon.rgba_bytes[si : si + 4]
            else:
                inv = 255 - alpha
                out[di] = (icon.rgba_bytes[si] * alpha + out[di] * inv) // 255
                out[di + 1] = (icon.rgba_bytes[si + 1] * alpha + out[di + 1] * inv) // 255
                out[di + 2] = (icon.rgba_bytes[si + 2] * alpha + out[di + 2] * inv) // 255
                out[di + 3] = 255
    return RgbaFrame(width=canvas.width, height=canvas.height, rgba_bytes=bytes(out))


def _resize_rgba_bilinear(frame: RgbaFrame, scale: float) -> RgbaFrame:
    """Resize an RGBA frame via bilinear interpolation for multi-scale test synthesis."""
    sw = max(1, round(frame.width * scale))
    sh = max(1, round(frame.height * scale))
    out = bytearray(sw * sh * 4)
    inv_x = frame.width / sw
    inv_y = frame.height / sh
    max_x = frame.width - 1
    max_y = frame.height - 1
    src = frame.rgba_bytes
    dst = 0
    for y in range(sh):
        sy = max(0.0, min(float(max_y), (y + 0.5) * inv_y - 0.5))
        y0 = int(sy)
        y1 = min(max_y, y0 + 1)
        fy = sy - y0
        for x in range(sw):
            sx = max(0.0, min(float(max_x), (x + 0.5) * inv_x - 0.5))
            x0 = int(sx)
            x1 = min(max_x, x0 + 1)
            fx = sx - x0
            w00 = (1.0 - fx) * (1.0 - fy)
            w10 = fx * (1.0 - fy)
            w01 = (1.0 - fx) * fy
            w11 = fx * fy
            i00 = (y0 * frame.width + x0) * 4
            i10 = (y0 * frame.width + x1) * 4
            i01 = (y1 * frame.width + x0) * 4
            i11 = (y1 * frame.width + x1) * 4
            a_val = (
                w00 * src[i00 + 3]
                + w10 * src[i10 + 3]
                + w01 * src[i01 + 3]
                + w11 * src[i11 + 3]
            )
            a_int = min(255, max(0, int(round(a_val))))
            if a_val > 1e-6:
                for ch in range(3):
                    num = (
                        w00 * src[i00 + 3] * src[i00 + ch]
                        + w10 * src[i10 + 3] * src[i10 + ch]
                        + w01 * src[i01 + 3] * src[i01 + ch]
                        + w11 * src[i11 + 3] * src[i11 + ch]
                    )
                    out[dst + ch] = min(255, max(0, int(round(num / a_val))))
            out[dst + 3] = a_int
            dst += 4
    return RgbaFrame(width=sw, height=sh, rgba_bytes=bytes(out))


class TestPngCodec(unittest.TestCase):
    def test_roundtrip_all_five_filters_rgba(self) -> None:
        frame = _make_textured_canvas(37, 29, seed=91)
        # First verify roundtrip with tier3_visual.encode_rgba_to_png (Filter 0).
        decoded_std = decode_png_to_rgba(encode_rgba_to_png(frame.width, frame.height, frame.rgba_bytes))
        self.assertEqual(decoded_std, frame)

        # Verify each individual RFC 2083 filter (0..4) plus mixed per-row filters.
        filter_cases = [[0], [1], [2], [3], [4], [0, 1, 2, 3, 4]]
        for modes in filter_cases:
            with self.subTest(filter_modes=modes):
                png_bytes = _encode_png_custom(
                    width=frame.width,
                    height=frame.height,
                    color_type=6,
                    raw_pixels=frame.rgba_bytes,
                    filter_modes=modes,
                )
                decoded = decode_png_to_rgba(png_bytes)
                self.assertEqual(decoded.width, frame.width)
                self.assertEqual(decoded.height, frame.height)
                self.assertEqual(decoded.rgba_bytes, frame.rgba_bytes)

    def test_decode_color_types_0_2_3_4_with_trns(self) -> None:
        w, h = 15, 11

        # Color Type 0: 8-bit Grayscale + tRNS
        gray = bytes((x * 17 + y * 23) & 0xFF for y in range(h) for x in range(w))
        trns_gray_val = gray[0]
        png_gray = _encode_png_custom(
            width=w,
            height=h,
            color_type=0,
            raw_pixels=gray,
            filter_modes=[0, 1, 2, 3, 4],
            trns=struct.pack(">H", trns_gray_val),
        )
        decoded_gray = decode_png_to_rgba(png_gray)
        expected_gray_rgba = bytearray()
        for v in gray:
            expected_gray_rgba.extend((v, v, v, 0 if v == trns_gray_val else 255))
        self.assertEqual(decoded_gray.rgba_bytes, bytes(expected_gray_rgba))

        # Color Type 2: 8-bit RGB + tRNS
        rgb = bytearray()
        for y in range(h):
            for x in range(w):
                rgb.extend(((x * 13 + 7) & 0xFF, (y * 19 + 11) & 0xFF, ((x + y) * 9) & 0xFF))
        tr, tg, tb = rgb[0], rgb[1], rgb[2]
        png_rgb = _encode_png_custom(
            width=w,
            height=h,
            color_type=2,
            raw_pixels=bytes(rgb),
            filter_modes=[4, 3, 2, 1, 0],
            trns=struct.pack(">HHH", tr, tg, tb),
        )
        decoded_rgb = decode_png_to_rgba(png_rgb)
        expected_rgb_rgba = bytearray()
        for i in range(0, len(rgb), 3):
            r, g, b = rgb[i], rgb[i + 1], rgb[i + 2]
            a = 0 if (r, g, b) == (tr, tg, tb) else 255
            expected_rgb_rgba.extend((r, g, b, a))
        self.assertEqual(decoded_rgb.rgba_bytes, bytes(expected_rgb_rgba))

        # Color Type 3: Indexed PLTE + tRNS
        palette = bytes([
            255, 0, 0,
            0, 255, 0,
            0, 0, 255,
            128, 64, 32,
        ])
        trns_plte = bytes([0, 128])  # index 0 -> a=0, index 1 -> a=128, index 2/3 -> a=255
        indices = bytes(((x + y * 3) % 4) for y in range(h) for x in range(w))
        png_plte = _encode_png_custom(
            width=w,
            height=h,
            color_type=3,
            raw_pixels=indices,
            filter_modes=[1, 4, 2],
            palette=palette,
            trns=trns_plte,
        )
        decoded_plte = decode_png_to_rgba(png_plte)
        lut = [
            (255, 0, 0, 0),
            (0, 255, 0, 128),
            (0, 0, 255, 255),
            (128, 64, 32, 255),
        ]
        expected_plte = bytearray()
        for idx in indices:
            expected_plte.extend(lut[idx])
        self.assertEqual(decoded_plte.rgba_bytes, bytes(expected_plte))

        # Color Type 4: Grayscale + Alpha
        ga = bytearray()
        for y in range(h):
            for x in range(w):
                ga.extend((((x * 11 + y * 5) & 0xFF), ((x * 29) & 0xFF)))
        png_ga = _encode_png_custom(
            width=w,
            height=h,
            color_type=4,
            raw_pixels=bytes(ga),
            filter_modes=[3, 4],
        )
        decoded_ga = decode_png_to_rgba(png_ga)
        expected_ga = bytearray()
        for i in range(0, len(ga), 2):
            v, a = ga[i], ga[i + 1]
            expected_ga.extend((v, v, v, a))
        self.assertEqual(decoded_ga.rgba_bytes, bytes(expected_ga))

    def test_reject_malformed_and_bomb_pngs(self) -> None:
        # Invalid signature
        with self.assertRaises(PngDecodeError):
            decode_png_to_rgba(b"not-a-png-at-all")

        # Dimension bomb (exceeds MAX_PNG_WIDTH / MAX_PNG_PIXELS)
        bomb_ihdr = struct.pack(">IIBBBBB", 50_000, 50_000, 8, 6, 0, 0, 0)
        bomb_png = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", bomb_ihdr)
            + _png_chunk(b"IDAT", zlib.compress(b"\x00" * 16))
            + _png_chunk(b"IEND", b"")
        )
        with self.assertRaises(PngDecodeError):
            decode_png_to_rgba(bomb_png)

        # Zlib decompression bomb (tiny 4x4 header claiming huge uncompressed stream)
        tiny_ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 6, 0, 0, 0)
        oversized_idat = zlib.compress(b"\x00" * (256 * 1024), level=9)
        zlib_bomb_png = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", tiny_ihdr)
            + _png_chunk(b"IDAT", oversized_idat)
            + _png_chunk(b"IEND", b"")
        )
        with self.assertRaises(PngDecodeError):
            decode_png_to_rgba(zlib_bomb_png)

        # Corrupted CRC
        valid_png = bytearray(encode_rgba_to_png(4, 4, bytes(4 * 4 * 4)))
        valid_png[-1] ^= 0xFF
        with self.assertRaises(PngDecodeError):
            decode_png_to_rgba(bytes(valid_png))

        # Interlaced PNG rejected
        interlaced = _encode_png_custom(
            width=4,
            height=4,
            color_type=6,
            raw_pixels=bytes(4 * 4 * 4),
            filter_modes=[0],
            interlace=1,
        )
        with self.assertRaises(PngDecodeError):
            decode_png_to_rgba(interlaced)


class TestPatchMatcherAndCatalog(unittest.TestCase):
    def test_locate_transparent_edge_icon_in_large_canvas(self) -> None:
        canvas = _make_textured_canvas(640, 480, seed=23)
        icon = _make_icon_with_transparent_border(28)
        target_tl = (413, 287)
        scene = _composite_icon(canvas, icon, top_left=target_tl)

        matcher = PatchTemplateMatcher()
        t0 = time.perf_counter()
        res = matcher.locate_patch(scene, icon, threshold=0.88)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        self.assertIsInstance(res, PatchMatchResult)
        self.assertTrue(res.found)
        self.assertEqual(res.top_left, target_tl)
        self.assertEqual(res.size, (28, 28))
        self.assertEqual(res.x, target_tl[0] + 14)
        self.assertEqual(res.y, target_tl[1] + 14)
        self.assertGreaterEqual(res.score, 0.98)
        self.assertAlmostEqual(res.scale, 1.0)
        # Generous upper bound for CI while ensuring pyramid + sparse pruning stays fast.
        self.assertLess(elapsed_ms, 2000.0)

        # Verify ROI + offset calculation maps back to full-frame coordinates accurately.
        res_roi = matcher.locate_patch(
            scene,
            icon,
            threshold=0.88,
            roi=(360, 240, 140, 120),
            offset=(5, -3),
        )
        self.assertTrue(res_roi.found)
        self.assertEqual(res_roi.top_left, target_tl)
        self.assertEqual(res_roi.x, target_tl[0] + 14 + 5)
        self.assertEqual(res_roi.y, target_tl[1] + 14 - 3)

    def test_absent_patch_rejected_with_low_score(self) -> None:
        canvas = _make_textured_canvas(360, 240, seed=53)
        icon = _make_icon_with_transparent_border(24)

        matcher = PatchTemplateMatcher()
        res = matcher.locate_patch(canvas, icon, threshold=0.88)
        self.assertFalse(res.found)
        self.assertLess(res.score, 0.88)
        self.assertEqual((res.x, res.y), (0, 0))

        # Fully transparent needle should gracefully return found=False without division error.
        empty_needle = RgbaFrame(width=12, height=12, rgba_bytes=bytes(12 * 12 * 4))
        res_empty = matcher.locate_patch(canvas, empty_needle, threshold=0.88)
        self.assertFalse(res_empty.found)
        self.assertEqual(res_empty.score, 0.0)

    def test_multiscale_matching(self) -> None:
        canvas = _make_textured_canvas(420, 300, seed=71)
        icon = _make_icon_with_transparent_border(28)
        scaled_icon = _resize_rgba_bilinear(icon, 1.25)
        target_tl = (231, 142)
        scene = _composite_icon(canvas, scaled_icon, top_left=target_tl)

        matcher = PatchTemplateMatcher()
        res = matcher.locate_patch(
            scene,
            icon,
            threshold=0.88,
            scales=(0.75, 1.0, 1.25),
        )
        self.assertTrue(res.found)
        self.assertAlmostEqual(res.scale, 1.25, places=3)
        self.assertGreaterEqual(res.score, 0.90)
        expected_cx = target_tl[0] + scaled_icon.width // 2
        expected_cy = target_tl[1] + scaled_icon.height // 2
        self.assertLessEqual(abs(res.x - expected_cx), 1)
        self.assertLessEqual(abs(res.y - expected_cy), 1)

    def test_anchor_catalog_persistence_and_grounder(self) -> None:
        icon = _make_icon_with_transparent_border(24)
        icon_png = icon.to_png()
        canvas = _make_textured_canvas(320, 220, seed=109)
        target_tl = (180, 96)
        scene_png = _composite_icon(canvas, icon, top_left=target_tl).to_png()
        absent_png = canvas.to_png()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            anchor_dir = tmp_path / "anchors"
            file_png = tmp_path / "source_patch.png"
            file_png.write_bytes(icon_png)

            catalog = AnchorCatalog(anchor_dir=anchor_dir)
            spec1 = catalog.register_bytes(
                "login:submit_btn",
                icon_png,
                threshold=0.90,
                offset=(4, -2),
                roi_hint=(140, 60, 120, 100),
            )
            spec2 = catalog.register_file(
                "nav_home",
                file_png,
                threshold=0.88,
            )
            self.assertIsInstance(spec1, AnchorSpec)
            self.assertEqual(spec1.width, 24)
            self.assertEqual(spec1.height, 24)
            self.assertEqual(spec2.anchor_id, "nav_home")

            # Re-instantiate from disk and verify complete roundtrip persistence.
            reloaded = AnchorCatalog(anchor_dir=anchor_dir)
            listed_ids = [item.anchor_id for item in reloaded.list_anchors()]
            self.assertEqual(listed_ids, ["login:submit_btn", "nav_home"])
            fetched = reloaded.get("login:submit_btn")
            self.assertEqual(fetched.png_bytes, icon_png)
            self.assertEqual(fetched.threshold, 0.90)
            self.assertEqual(fetched.offset, (4, -2))
            self.assertEqual(fetched.roi_hint, (140, 60, 120, 100))

            grounder = PatchAnchorGrounder(reloaded)
            self.assertIsInstance(grounder, VisualGrounder)

            # Keyword invocation matching VisualGrounder protocol
            x, y = grounder.locate(
                png_bytes=scene_png,
                query="login:submit_btn",
                hwnd=4242,
            )
            self.assertEqual((x, y), (target_tl[0] + 12 + 4, target_tl[1] + 12 - 2))

            # Positional invocation compatibility
            x2, y2 = grounder.locate(scene_png, "nav_home", 4242)
            self.assertEqual((x2, y2), (target_tl[0] + 12, target_tl[1] + 12))

            # Below threshold raises LookupError
            with self.assertRaises(LookupError):
                grounder.locate(png_bytes=absent_png, query="login:submit_btn", hwnd=4242)

            # Unknown anchor ID also raises LookupError
            with self.assertRaises(LookupError):
                grounder.locate(png_bytes=scene_png, query="nonexistent_anchor", hwnd=4242)

            # Default anchor_dir resolves under JIZAI_HOME/anchors
            fake_home = (tmp_path / "jizai_home_test").resolve()
            with mock.patch.dict(os.environ, {ENV_HOME: str(fake_home)}):
                default_catalog = AnchorCatalog()
                self.assertEqual(default_catalog.anchor_dir, fake_home / "anchors")


if __name__ == "__main__":
    unittest.main()
