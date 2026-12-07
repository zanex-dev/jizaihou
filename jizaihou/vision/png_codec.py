"""RFC 2083 pure-stdlib PNG decoder to 8-bit RGBA frames."""

from __future__ import annotations

import struct
import zlib

from jizaihou.channels.tier3_visual import RgbaFrame

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

# Decompression / dimension bomb guardrails.
MAX_PNG_WIDTH = 16_384
MAX_PNG_HEIGHT = 16_384
MAX_PNG_PIXELS = 33_554_432  # 32 megapixels (~128 MiB RGBA)
MAX_DECOMPRESSED_BYTES = MAX_PNG_PIXELS * 4 + MAX_PNG_HEIGHT

_SUPPORTED_COLOR_TYPES: dict[int, int] = {
    0: 1,  # Grayscale
    2: 3,  # Truecolor (RGB)
    3: 1,  # Indexed-color (PLTE)
    4: 2,  # Grayscale with alpha
    6: 4,  # Truecolor with alpha (RGBA)
}


class PngDecodeError(ValueError):
    """Raised when PNG input is malformed, unsupported, or exceeds safety limits."""


def _unfilter_scanlines(
    raw: bytes,
    *,
    width: int,
    height: int,
    bpp: int,
) -> bytes:
    """Reverse RFC 2083 scanline filters (0:None, 1:Sub, 2:Up, 3:Average, 4:Paeth)."""
    stride = width * bpp
    expected_len = height * (stride + 1)
    if len(raw) != expected_len:
        raise PngDecodeError(
            f"Decompressed IDAT size mismatch: expected {expected_len}, got {len(raw)}"
        )

    out = bytearray(height * stride)
    prev = bytearray(stride)
    pos = 0
    out_pos = 0

    for _ in range(height):
        filter_type = raw[pos]
        pos += 1
        row_end = pos + stride
        curr = bytearray(stride)

        if filter_type == 0:  # None
            curr[:] = raw[pos:row_end]
        elif filter_type == 1:  # Sub
            curr[:bpp] = raw[pos : pos + bpp]
            for i in range(bpp, stride):
                curr[i] = (raw[pos + i] + curr[i - bpp]) & 0xFF
        elif filter_type == 2:  # Up
            for i in range(stride):
                curr[i] = (raw[pos + i] + prev[i]) & 0xFF
        elif filter_type == 3:  # Average
            for i in range(bpp):
                curr[i] = (raw[pos + i] + (prev[i] >> 1)) & 0xFF
            for i in range(bpp, stride):
                curr[i] = (raw[pos + i] + ((curr[i - bpp] + prev[i]) >> 1)) & 0xFF
        elif filter_type == 4:  # Paeth
            # For i < bpp, left (a) = 0 and upper-left (c) = 0, so Paeth(0, b, 0) == b.
            for i in range(bpp):
                curr[i] = (raw[pos + i] + prev[i]) & 0xFF
            for i in range(bpp, stride):
                a = curr[i - bpp]
                b = prev[i]
                c = prev[i - bpp]
                p = a + b - c
                pa = p - a
                if pa < 0:
                    pa = -pa
                pb = p - b
                if pb < 0:
                    pb = -pb
                pc = p - c
                if pc < 0:
                    pc = -pc
                if pa <= pb and pa <= pc:
                    pr = a
                elif pb <= pc:
                    pr = b
                else:
                    pr = c
                curr[i] = (raw[pos + i] + pr) & 0xFF
        else:
            raise PngDecodeError(f"Unsupported PNG scanline filter type: {filter_type}")

        out[out_pos : out_pos + stride] = curr
        prev = curr
        pos = row_end
        out_pos += stride

    return bytes(out)


def _convert_to_rgba(
    pixels: bytes,
    *,
    width: int,
    height: int,
    color_type: int,
    palette: bytes | None,
    trns: bytes | None,
) -> bytes:
    """Convert unfiltered 8-bit scanline pixels into packed 8-bit RGBA bytes."""
    pixel_count = width * height

    if color_type == 6:  # RGBA
        return pixels

    if color_type == 2:  # RGB
        out = bytearray(pixel_count * 4)
        out[0::4] = pixels[0::3]
        out[1::4] = pixels[1::3]
        out[2::4] = pixels[2::3]
        out[3::4] = b"\xff" * pixel_count
        if trns is not None:
            if len(trns) != 6:
                raise PngDecodeError(f"Invalid tRNS chunk length for RGB: {len(trns)}")
            tr, tg, tb = struct.unpack(">HHH", trns)
            tr &= 0xFF
            tg &= 0xFF
            tb &= 0xFF
            for idx in range(pixel_count):
                p3 = idx * 3
                if pixels[p3] == tr and pixels[p3 + 1] == tg and pixels[p3 + 2] == tb:
                    out[idx * 4 + 3] = 0
        return bytes(out)

    if color_type == 0:  # Grayscale
        out = bytearray(pixel_count * 4)
        out[0::4] = pixels
        out[1::4] = pixels
        out[2::4] = pixels
        out[3::4] = b"\xff" * pixel_count
        if trns is not None:
            if len(trns) != 2:
                raise PngDecodeError(f"Invalid tRNS chunk length for Grayscale: {len(trns)}")
            (tgray,) = struct.unpack(">H", trns)
            tgray &= 0xFF
            for idx, val in enumerate(pixels):
                if val == tgray:
                    out[idx * 4 + 3] = 0
        return bytes(out)

    if color_type == 4:  # Grayscale + Alpha
        out = bytearray(pixel_count * 4)
        gray = pixels[0::2]
        out[0::4] = gray
        out[1::4] = gray
        out[2::4] = gray
        out[3::4] = pixels[1::2]
        return bytes(out)

    if color_type == 3:  # Indexed-color (PLTE)
        if palette is None:
            raise PngDecodeError("Indexed-color PNG missing required PLTE chunk")
        if len(palette) == 0 or len(palette) % 3 != 0:
            raise PngDecodeError(f"Invalid PLTE chunk length: {len(palette)}")
        entry_count = len(palette) // 3
        if entry_count > 256:
            raise PngDecodeError(f"PLTE chunk has too many entries: {entry_count}")
        if trns is not None and len(trns) > entry_count:
            raise PngDecodeError(
                f"tRNS chunk length ({len(trns)}) exceeds PLTE entries ({entry_count})"
            )

        lut: list[bytes] = []
        for idx in range(entry_count):
            base = idx * 3
            alpha = trns[idx] if (trns is not None and idx < len(trns)) else 255
            lut.append(bytes((palette[base], palette[base + 1], palette[base + 2], alpha)))

        if pixels and max(pixels) >= entry_count:
            raise PngDecodeError(
                f"Palette index {max(pixels)} out of range for {entry_count} PLTE entries"
            )
        return b"".join(map(lut.__getitem__, pixels))

    raise PngDecodeError(f"Unsupported PNG color type: {color_type}")


def decode_png_to_rgba(png_bytes: bytes) -> RgbaFrame:
    """Decode an RFC 2083 8-bit PNG byte stream into an in-memory ``RgbaFrame``.

    Supports 8-bit non-interlaced Color Types 0 (Grayscale), 2 (RGB), 3 (Indexed PLTE),
    4 (Grayscale+Alpha), and 6 (RGBA), all 5 scanline filters (None/Sub/Up/Average/Paeth),
    optional ``tRNS`` transparency chunks, CRC32 verification, and anti-bomb size limits.
    """
    if not isinstance(png_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("png_bytes must be a bytes-like object")

    data = bytes(png_bytes)
    if len(data) < len(_PNG_SIGNATURE) + 12 or data[:8] != _PNG_SIGNATURE:
        raise PngDecodeError("Invalid PNG signature")

    offset = 8
    data_len = len(data)
    ihdr_parsed = False
    iend_seen = False

    width = 0
    height = 0
    color_type = 0
    bpp = 0
    palette: bytes | None = None
    trns: bytes | None = None
    idat_chunks: list[bytes] = []

    while offset < data_len:
        if offset + 12 > data_len:
            raise PngDecodeError("Truncated PNG chunk header")
        (chunk_len,) = struct.unpack_from(">I", data, offset)
        chunk_type = data[offset + 4 : offset + 8]
        data_start = offset + 8
        data_end = data_start + chunk_len
        crc_end = data_end + 4
        if crc_end > data_len:
            raise PngDecodeError(f"Truncated PNG chunk {chunk_type!r}")

        chunk_data = data[data_start:data_end]
        (expected_crc,) = struct.unpack_from(">I", data, data_end)
        actual_crc = zlib.crc32(data[offset + 4 : data_end]) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise PngDecodeError(
                f"CRC mismatch in PNG chunk {chunk_type!r}: "
                f"expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
            )
        offset = crc_end

        if not ihdr_parsed:
            if chunk_type != b"IHDR":
                raise PngDecodeError(f"First PNG chunk must be IHDR, got {chunk_type!r}")
            if chunk_len != 13:
                raise PngDecodeError(f"Invalid IHDR chunk length: {chunk_len}")
            width, height, bit_depth, color_type, compression, filter_method, interlace = (
                struct.unpack(">IIBBBBB", chunk_data)
            )
            if width <= 0 or height <= 0:
                raise PngDecodeError(f"Invalid PNG dimensions: {width}x{height}")
            if width > MAX_PNG_WIDTH or height > MAX_PNG_HEIGHT:
                raise PngDecodeError(
                    f"PNG dimensions {width}x{height} exceed safety limit "
                    f"({MAX_PNG_WIDTH}x{MAX_PNG_HEIGHT})"
                )
            if width * height > MAX_PNG_PIXELS:
                raise PngDecodeError(
                    f"PNG pixel count {width * height} exceeds safety limit ({MAX_PNG_PIXELS})"
                )
            if bit_depth != 8:
                raise PngDecodeError(f"Only 8-bit PNG is supported, got {bit_depth}-bit")
            if color_type not in _SUPPORTED_COLOR_TYPES:
                raise PngDecodeError(f"Unsupported PNG color type: {color_type}")
            if compression != 0:
                raise PngDecodeError(f"Unsupported PNG compression method: {compression}")
            if filter_method != 0:
                raise PngDecodeError(f"Unsupported PNG filter method: {filter_method}")
            if interlace != 0:
                raise PngDecodeError(f"Interlaced PNG is not supported (interlace={interlace})")

            bpp = _SUPPORTED_COLOR_TYPES[color_type]
            ihdr_parsed = True
            continue

        if chunk_type == b"IHDR":
            raise PngDecodeError("Duplicate IHDR chunk")
        if chunk_type == b"PLTE":
            if palette is not None:
                raise PngDecodeError("Duplicate PLTE chunk")
            palette = chunk_data
        elif chunk_type == b"tRNS":
            if trns is not None:
                raise PngDecodeError("Duplicate tRNS chunk")
            trns = chunk_data
        elif chunk_type == b"IDAT":
            idat_chunks.append(chunk_data)
        elif chunk_type == b"IEND":
            if chunk_len != 0:
                raise PngDecodeError(f"Invalid IEND chunk length: {chunk_len}")
            iend_seen = True
            break

    if not ihdr_parsed:
        raise PngDecodeError("PNG stream missing IHDR chunk")
    if not iend_seen:
        raise PngDecodeError("PNG stream missing IEND chunk")
    if not idat_chunks:
        raise PngDecodeError("PNG stream missing IDAT chunk")

    expected_raw_size = height * (width * bpp + 1)
    if expected_raw_size > MAX_DECOMPRESSED_BYTES:
        raise PngDecodeError(
            f"Expected decompressed size {expected_raw_size} exceeds safety limit "
            f"({MAX_DECOMPRESSED_BYTES})"
        )

    compressed = b"".join(idat_chunks)
    decompressor = zlib.decompressobj()
    try:
        raw_scanlines = decompressor.decompress(compressed, expected_raw_size + 1)
        if not decompressor.eof:
            if decompressor.unconsumed_tail:
                raise PngDecodeError("PNG IDAT decompression exceeded expected size (possible bomb)")
            tail = decompressor.flush(max(1, expected_raw_size + 1 - len(raw_scanlines)))
            raw_scanlines += tail
    except zlib.error as exc:
        raise PngDecodeError(f"Failed to decompress PNG IDAT stream: {exc}") from exc

    if len(raw_scanlines) > expected_raw_size or decompressor.unconsumed_tail:
        raise PngDecodeError("PNG IDAT decompression exceeded expected size (possible bomb)")
    if len(raw_scanlines) != expected_raw_size:
        raise PngDecodeError(
            f"Decompressed PNG data truncated: expected {expected_raw_size}, got {len(raw_scanlines)}"
        )

    unfiltered = _unfilter_scanlines(raw_scanlines, width=width, height=height, bpp=bpp)
    rgba_bytes = _convert_to_rgba(
        unfiltered,
        width=width,
        height=height,
        color_type=color_type,
        palette=palette,
        trns=trns,
    )
    return RgbaFrame(width=width, height=height, rgba_bytes=rgba_bytes)


__all__ = [
    "MAX_DECOMPRESSED_BYTES",
    "MAX_PNG_HEIGHT",
    "MAX_PNG_PIXELS",
    "MAX_PNG_WIDTH",
    "PngDecodeError",
    "decode_png_to_rgba",
]
