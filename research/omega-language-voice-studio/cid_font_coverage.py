"""Coverage and pixel-width audit for the author’s 5×9 font (not native CID)."""
from collections import Counter
from copy import deepcopy
import re
import unicodedata

from cid_assets import author_font, validate_font

ADVANCE = 6
LINE_HEIGHT = 9
# Latin homoglyphs retain their distinct Unicode code points. The shapes are
# reused intentionally; original source glyphs are never changed.
_ALIASES = dict(zip("ABCEHIKMOPTXYaceikopy", "АВСЕНІКМОРТХУасеікору", strict=True))
_ALIASES.update({"'": "’", "ʼ": "’", "–": "-", "\u00a0": " ", "\u202f": " "})

# Author-drawn Latin and punctuation additions; empty rows are still explicit.
_EXTRA = r"""
D 00 1e 11 11 11 11 11 1e 00
F 00 1f 10 10 1e 10 10 10 00
G 00 0e 11 10 17 11 11 0e 00
J 00 07 02 02 02 02 12 0c 00
L 00 10 10 10 10 10 10 1f 00
N 00 11 19 19 15 13 13 11 00
Q 00 0e 11 11 11 15 12 0d 00
R 00 1e 11 11 1e 14 12 11 00
S 00 0f 10 10 0e 01 01 1e 00
U 00 11 11 11 11 11 11 0e 00
V 00 11 11 11 11 11 0a 04 00
W 00 11 11 11 15 15 1b 11 00
Z 00 1f 01 02 04 08 10 1f 00
b 00 10 10 1e 11 11 11 1e 00
d 00 01 01 0f 11 11 11 0f 00
f 00 06 08 1c 08 08 08 08 00
g 00 00 00 0f 11 11 0f 01 0e
h 00 10 10 1e 11 11 11 11 00
j 00 00 02 00 06 02 02 12 0c
l 00 0c 04 04 04 04 04 0e 00
m 00 00 00 1a 15 15 15 15 00
n 00 00 00 1e 11 11 11 11 00
q 00 00 00 0f 11 11 0f 01 01
r 00 00 00 16 19 10 10 10 00
s 00 00 00 0f 10 0e 01 1e 00
t 00 08 08 1c 08 08 09 06 00
u 00 00 00 11 11 11 13 0d 00
v 00 00 00 11 11 11 0a 04 00
w 00 00 00 11 11 15 15 0a 00
x 00 00 00 11 0a 04 0a 11 00
z 00 00 00 1f 02 04 08 1f 00
+ 00 00 04 04 1f 04 04 00 00
= 00 00 00 1f 00 1f 00 00 00
; 00 00 00 04 00 00 04 04 08
" 00 0a 0a 00 00 00 00 00 00
( 00 02 04 08 08 08 04 02 00
) 00 08 04 02 02 02 04 08 00
[ 00 0e 08 08 08 08 08 0e 00
] 00 0e 02 02 02 02 02 0e 00
& 00 0c 12 14 08 15 12 0d 00
% 00 19 1a 02 04 08 0b 13 00
# 00 0a 0a 1f 0a 1f 0a 0a 00
* 00 00 15 0e 1f 0e 15 00 00
@ 00 0e 11 17 15 17 10 0e 00
_ 00 00 00 00 00 00 00 00 1f
° 00 0c 12 12 0c 00 00 00 00
… 00 00 00 00 00 00 00 15 00
— 00 00 00 00 1f 00 00 00 00
« 00 00 00 05 0a 14 0a 05 00
» 00 00 00 14 0a 05 0a 14 00
№ 00 11 19 15 13 11 07 05 07
\ 00 10 08 08 04 02 02 01 00
$ 00 04 0f 14 0e 05 1e 04 00
< 00 01 02 04 08 04 02 01 00
> 00 10 08 04 02 04 08 10 00
^ 00 04 0a 11 00 00 00 00 00
| 00 04 04 04 04 04 04 04 00
{ 00 06 04 04 08 04 04 06 00
} 00 0c 04 04 02 04 04 0c 00
~ 00 00 00 00 09 16 00 00 00
` 00 08 04 00 00 00 00 00 00
"""

def bilingual_font():
    result = deepcopy(author_font())
    glyphs = result["glyphs"]
    glyphs[" "] = [0] * 9
    for ch, source in _ALIASES.items():
        if ch in glyphs:
            raise ValueError("duplicate bilingual glyph")
        glyphs[ch] = list(glyphs[source])
    for line in _EXTRA.strip().splitlines():
        ch, *rows = line.split()
        if ch in glyphs:
            raise ValueError("duplicate bilingual glyph")
        glyphs[ch] = [int(row, 16) for row in rows]
    if any(ch not in glyphs for ch in map(chr, range(32,127))):
        raise ValueError("missing printable ASCII")
    return validate_font(result, full=True)


def measure(text, *, font=None, width_px=None, height_px=None):
    """Measure author glyph cells; preserve formatting/placeholder uncertainty.

    [br:] or newline begins a new line. Printf dynamic substitutions are not
    guessed, and their bounds are lower bounds. Literal %% becomes one %.
    """
    if type(text) is not str or len(text) > 32_768:
        raise ValueError("expected local text up to 32768 code points")
    if any(v is not None and (type(v) is not int or not 1<=v<=10000)
           for v in (width_px, height_px)):
        raise ValueError("invalid optional author-preview dimensions")
    font = bilingual_font() if font is None else validate_font(font)
    missing = Counter()
    advances, placeholders = [], []
    for line in re.split(r"\[br:\]|\r\n|\r|\n", unicodedata.normalize("NFC", text)):
        step = 0
        for token in re.findall(r"%%|%[ds]|.", line, flags=re.S):
            if token in ("%d", "%s"):
                placeholders.append(token)
                continue
            ch = "%" if token == "%%" else token
            if ch not in font["glyphs"]:
                missing[ch] += 1
            step += ADVANCE
        advances.append(step)
    w, h = max(advances), len(advances)*LINE_HEIGHT
    xbad = bool(width_px is not None and w > width_px)
    ybad = bool(height_px is not None and h > height_px)
    return {
        "profile": "author-5x9-6px-not-native-CID",
        "line_advances_px": advances,
        "width_px_lower_bound": w,
        "height_px_with_literal_breaks": h,
        "missing_codepoints": {f"U+{ord(ch):04X}":n for ch,n in sorted(missing.items())},
        "dynamic_placeholders": placeholders,
        "width_px_limit": width_px,
        "height_px_limit": height_px,
        "exceeds_known_preview_width": xbad,
        "exceeds_known_preview_height": ybad,
        "fits_supplied_lab_box": False if xbad or ybad else (
            True if width_px is not None and height_px is not None
            and not missing and not placeholders else None),
    }
