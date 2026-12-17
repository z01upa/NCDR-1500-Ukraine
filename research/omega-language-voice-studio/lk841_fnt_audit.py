"""Laboratory read-only metadata auditing for tightly packed Windows FNT v2.

For locally obtained WinCE head-unit assets. Not a CID firmware font parser.
No glyph bitmaps are exported. No firmware, sideload or install functionality.
"""
import argparse
import ctypes
import ctypes.util
import hashlib
import json
from pathlib import Path
import struct

TABLE = 118


def audit(blob):
    if not isinstance(blob, bytes) or not TABLE <= len(blob) <= 65535:
        raise ValueError("expected a bounded FNT v2 byte stream")
    u16 = lambda off: struct.unpack_from("<H", blob, off)[0]
    u32 = lambda off: struct.unpack_from("<I", blob, off)[0]
    if u16(0) != 0x200 or u32(2) != len(blob) or u16(66) != 0:
        raise ValueError("not the supported v2 raster profile")
    height, ascent = u16(88), u16(74)
    first, last, charset = blob[95], blob[96], blob[85]
    if not 0 < height <= 256 or ascent > height or last < first:
        raise ValueError("invalid metrics")
    count = last-first+1
    bitmap, face = u32(113), u32(105)
    if not TABLE+4*(count+1) == bitmap < face < len(blob):
        raise ValueError("unreviewed glyph table extent")
    rows = [struct.unpack_from("<HH", blob, TABLE+4*i) for i in range(count+1)]
    if rows[0][1] != bitmap:
        raise ValueError("glyph bitmap region does not begin at declared offset")
    for (w, off), (_, end) in zip(rows, rows[1:]):
        if w>u16(93) or not bitmap<=off<=end<=face or end-off!=((w+7)//8)*height:
            raise ValueError("glyph bitmap bounds or geometry")
    last_w, pos = rows[-1]
    if (pos+((last_w+7)//8)*height != face or not 1<=len(blob[face:].rstrip(b"\0"))<=64
            or any(not 32<=x<=126 for x in blob[face:].rstrip(b"\0"))):
        raise ValueError("terminal slot/face name bounds")
    widths = dict(zip(range(first,last+1),(w for w,_ in rows[:-1]),strict=True))
    asciiw = [widths[cp] for cp in range(32,127) if cp in widths and widths[cp]]
    return {
        "format":"Windows FNT v2 compact raster",
        "filename_inferred":False,
        "sha256":hashlib.sha256(blob).hexdigest(),
        "file_size":len(blob),
        "pixel_height":height,"ascent":ascent,"charset_id":charset,
        "first_code":first,"last_code":last,"code_slots":count,
        "nonzero_width_slots":sum(w>0 for w in widths.values()),
        "empty_width_slots":sum(w==0 for w in widths.values()),
        "proportional_widths":u16(86)==0 and len(set(asciiw))>1,
        "ascii_width_min_px":min(asciiw,default=None),"ascii_width_max_px":max(asciiw,default=None),
        "sample_width_px": {c:widths.get(ord(c)) for c in " Wi"},
        "native_CID_format_confirmed":False,
        "glyphs_exported":False,
    }


def independent_freetype(blob, count):
    """A second parser from installed system FreeType. No writes or payload exports."""
    shared = ctypes.util.find_library("freetype")
    if not shared:
        raise ValueError("installed FreeType shared library required for independent control")
    c = ctypes
    ft=c.CDLL(shared)
    pv=c.c_void_p
    ft.FT_Init_FreeType.argtypes=[c.POINTER(pv)]
    ft.FT_New_Memory_Face.argtypes=[pv,c.c_char_p,c.c_long,c.c_long,c.POINTER(pv)]
    ft.FT_Get_Font_Format.argtypes=[pv]
    ft.FT_Get_Font_Format.restype=c.c_char_p
    ft.FT_Load_Glyph.argtypes=[pv,c.c_uint,c.c_int32]
    ft.FT_Done_Face.argtypes=[pv]
    ft.FT_Done_FreeType.argtypes=[pv]
    lib, f=pv(), pv()
    if ft.FT_Init_FreeType(c.byref(lib)):
        raise ValueError("FreeType initialization failed")
    try:
        if ft.FT_New_Memory_Face(lib,blob,len(blob),0,c.byref(f)):
            raise ValueError("FreeType did not load the font")
        try:
            fmt=ft.FT_Get_Font_Format(f)
            if fmt != b"Windows FNT" or ft.FT_Load_Glyph(f,count+1,0)==0:
                raise ValueError("unexpected FreeType format or glyph count")
            loaded = sum(ft.FT_Load_Glyph(f,i,0)==0 for i in range(1,count+1))
            return {"provider":"system FreeType","format":fmt.decode(),"loaded_slots":loaded}
        finally:
            ft.FT_Done_Face(f)
    finally:
        ft.FT_Done_FreeType(lib)


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("font",type=Path)
    p.add_argument("--freetype",action="store_true")
    a=p.parse_args()
    if not a.font.is_file() or not TABLE <= a.font.stat().st_size <= 65535:
        p.error("expected a small local FNT file")
    contents=a.font.read_bytes()
    result=audit(contents)
    if a.freetype:
        result["crosscheck"]=independent_freetype(contents,result["code_slots"])
    print(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2))
