"""Read ordinary v2 Windows bitmap FNT and composite explicit diagnostic pixels.

No loader hooks, graphics service, licensing checks, or font-family selection.
The scoped reader accepts standalone, contiguous raster strikes only.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from struct import unpack_from, pack, pack_into


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return sha256(raw).hexdigest()


@dataclass(frozen=True)
class Glyph:
    width: int
    rows: tuple[int, ...]


@dataclass(frozen=True)
class Strike:
    height: int
    ascent: int
    first: int
    entries: tuple[Glyph, ...]

    def glyph(self, c):
        n = c - self.first
        require(0 <= n < len(self.entries) and self.entries[n].width > 0,
                "byte has no reviewed raster glyph")
        return self.entries[n]


def fnt_bitmap(data):
    require(type(data) is bytes and 122 <= len(data) <= 65535, "v2 font length")
    version, length = unpack_from("<HI", data)
    typ, = unpack_from("<H", data, 66)
    ascent, = unpack_from("<H", data, 74)
    fixed, height = unpack_from("<2H", data, 86)
    max_width, = unpack_from("<H", data, 93)
    first, last = data[95:97]
    face, in_mem, bits = unpack_from("<3I", data, 105)
    n = last - first + 1
    require(version == 0x200 and length == len(data) and typ == 0 and
            in_mem == 0 and 0 < height <= 64 and 0 < ascent <= height and
            0 <= fixed <= max_width <= 64 and 0 < n <= 256 and
            118 + 4 * (n + 1) <= bits < face < length, "unsupported FNT strike header")
    cursor, rows = bits, []
    for i in range(n + 1):  # Final blank/sentinel entry also occupies bytes in this strike.
        w, offset = unpack_from("<2H", data, 118 + 4 * i)
        p = (w + 7) // 8
        end = offset + p * height
        require(w <= max_width and (not fixed or w == fixed) and offset == cursor
                and end <= face, "non-contiguous or unbounded glyph table")
        # Each whole vertical byte stripe precedes the next, high bit first.
        words = tuple(int.from_bytes(data[offset + y:end:height], "big") >> (p * 8 - w)
                      for y in range(height))
        if i < n:
            rows.append(Glyph(w, words))
        cursor = end
    require(cursor == face, "glyph region did not consume its exact span")
    return Strike(height, ascent, first, tuple(rows))


def verify_freetype(data, f):
    """Independent font driver, addressed by ordinal (not ANSI charset inference)."""
    import freetype as ft
    from importlib.metadata import version
    require(version("freetype-py") == "2.5.1", "expected pinned freetype-py==2.5.1")
    handle = ft.Face.from_bytes(data)
    require(handle.num_fixed_sizes == 1 and handle.num_glyphs == len(f.entries) + 1,
            "independent font catalogue differs")
    handle.select_size(0)
    flags = ft.FT_LOAD_RENDER | ft.FT_LOAD_MONOCHROME | ft.FT_LOAD_TARGET_MONO
    masks, blanks, lit = bytearray(), 0, 0
    for i, g in enumerate(f.entries, 1):
        if not g.width:
            blanks += 1  # Zero-width slots are not renderable; no fallback substituted.
            continue
        handle.load_glyph(i, flags)
        rr = handle.glyph.bitmap
        require((rr.width, rr.rows) == (g.width, f.height) and rr.pitch == (g.width+7)//8
                and rr.pixel_mode == ft.FT_PIXEL_MODE_MONO and handle.glyph.bitmap_top == f.ascent
                and handle.glyph.advance.x == g.width*64, "independent glyph metrics differ")
        raw = bytes(rr.buffer)
        words = tuple(int.from_bytes(raw[y:y+rr.pitch], "big") >> (rr.pitch*8-g.width)
                      for y in range(0, len(raw), rr.pitch))
        require(words == g.rows, f"independent FNT pixels differ at glyph ordinal {i}")
        masks.extend(pack("<HH", i, g.width))
        masks.extend(b"".join(pack("<Q", row) for row in words))
        lit += sum(x.bit_count() for x in words)
    return {"width_height_bearing_and_rows_equal":len(f.entries)-blanks, "zero_width_not_rendered":blanks,
            "visible_bits":lit, "verified_masks_sha256":sha(masks), "oracle":"FreeType WinFNT",
            "freetype_version":list(ft.version()), "freetype_py_version":version("freetype-py")}


def glyph_points(f, string, x, baseline):
    require(type(string) is bytes and 0 < len(string) <= 40 and
            type(x) is type(baseline) is int, "invalid detached glyph operation")
    start = x
    points = set()
    for c in string:
        glyph = f.glyph(c)
        for j, row in enumerate(glyph.rows):
            for i in range(glyph.width):
                if row & (1 << (glyph.width - 1 - i)):
                    points.add((x+i, baseline-f.ascent+j))
        x += glyph.width
    return points, x-start


def paint(f, string, xy, plane, width, height, pitch, color):
    """Diagnostic convention: queue x is left, queue y is baseline; not OEM metrics."""
    require(all(type(k) is int for k in (width,height,pitch,color)) and
            1 <= width <= 640 and 1 <= height <= 480 and width*2 <= pitch <= width*2+32 and
            type(plane) is bytes and len(plane) == height*pitch and 0 <= color <= 65535,
            "invalid detached RGB565 target")
    original, advance = glyph_points(f, string, *xy)
    points = {(x,y) for x,y in original if 0 <= x < width and 0 <= y < height}
    out = bytearray(plane)
    for x,y in points:
        pack_into("<H",out,y*pitch+2*x,color)
    changed = {(x,y) for y in range(height) for x in range(width)
               if out[y*pitch+2*x:y*pitch+2*x+2] != plane[y*pitch+2*x:y*pitch+2*x+2]}
    require(changed <= points and all(out[y*pitch+width*2:(y+1)*pitch] ==
            plane[y*pitch+width*2:(y+1)*pitch] for y in range(height)), "diagnostic raster escaped glyph mask")
    return bytes(out), {"advance":advance, "mask_bits":len(original), "visible_mask_bits":len(points),
                        "painted_delta_pixels":len(changed), "clipped_mask_bits":len(original)-len(points),
                        "mask_sha256":sha(b"".join(pack("<2i",*xy) for xy in sorted(points))),
                        "affected_bounds":([min(x for x,y in changed),min(y for x,y in changed),
                                             max(x for x,y in changed),max(y for x,y in changed)] if changed else None)}
