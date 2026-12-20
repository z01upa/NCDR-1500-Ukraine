"""Deterministic diagnostic pictures from parsed FEA rows, no live graphics.

Tiny 3x5 alphabet is authored for this preview. The optional caller-supplied
FNT raster is an ordinary font decode, never OEM font-family selection.
"""
from __future__ import annotations
from fractions import Fraction
import struct
import zlib

from scene_read_017 import KEYS, require, sha

W, H = 480, 264
BG = (16,28,42)
ROAD = (79,180,235)
TITLE = (250,222,116)
ROUTE = (242,109,127)
END = (171,247,177)
GLYPHS = dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -'.",(
    "25272","65656","34443","65556","74647","74644","34553","55755","72227","11152",
    "55655","44447","57755","57775","25552","65644","25573","65655","34616","72222",
    "55557","55552","55775","55255","55222","71247",
    "25552","26227","21647","21612","55711","74616","34652","71244","25252","25612",
    "00000","00700","22000","00002",
),strict=True))


def whole(n,d):
    return (abs(n)//d) * (-1 if n < 0 else 1)


def project(point,center,turn,extent):
    require(type(turn) is int and turn in (0,1,2,3)
            and type(extent) is int and 2 <= extent <= 1_000_000,"ordinary diagnostic camera")
    x,y = point[0]-center[0],point[1]-center[1]
    a,b = ((x,y),(-y,x),(-x,-y),(y,-x))[turn]
    return W//2 + whole(a*W,extent), H//2 - whole(b*W,extent)


def clip(a,b):
    # Liang–Barsky over exact rational parameters, especially rotated views.
    x,y=a
    dx,dy=b[0]-x,b[1]-y
    lo,hi=Fraction(0),Fraction(1)
    for p,q in ((-dx,x),(dx,W-1-x),(-dy,y),(dy,H-1-y)):
        if not p:
            if q < 0:
                return None
            continue
        t=Fraction(q,p)
        if p<0:
            lo=max(lo,t)
        else:
            hi=min(hi,t)
    if hi<lo:
        return None
    return tuple((round(x+t*dx),round(y+t*dy)) for t in (lo,hi))


def line(a,b):
    c=clip(a,b)
    if c is None:
        return
    a,b=c
    x,y=a
    dx,dy=abs(b[0]-x),-abs(b[1]-y)
    ix,iy=(1 if x<b[0] else -1),(1 if y<b[1] else -1)
    error=dx+dy
    while True:
        yield x,y
        if (x,y)==b:
            break
        t=2*error
        if t>=dy:
            error+=dy
            x+=ix
        if t<=dx:
            error+=dx
            y+=iy


def font_points(text,anchor):
    x,y=anchor
    for c in text.decode("ascii"):
        require(c in GLYPHS,"letter has no diagnostic glyph")
        for row,bits in enumerate(GLYPHS[c]):
            n=int(bits)
            for i in range(3):
                if n & (1 << (2-i)):
                    yield x+i,y-4+row
        x+=4


def encode_png(rgb):
    """One exact 24-bit opaque plane; no textual metadata or timestamps."""
    require(len(rgb)==W*H*3,"invalid raster extent")
    def chunk(label, payload):
        return struct.pack(">I",len(payload)) + label + payload + struct.pack(">I",zlib.crc32(label+payload))
    plain = b"".join(b"\0"+rgb[i:i+W*3] for i in range(0,len(rgb),W*3))
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",W,H,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(plain,9))+chunk(b"IEND",b"")


def compose(rows, *, scale, turn, center, extent, glyphs=font_points, route_strokes=()):
    require(type(scale) is int and scale in sum(KEYS,()), "unreviewed nominal selector")
    l,bit = next((n,1<<s.index(scale)) for n,s in enumerate(KEYS) if scale in s)
    plane = bytearray(bytes(BG)*W*H)
    visible=[f for f in rows if f.level==l and f.mask&bit]
    road_px, title_px = set(),set()
    labels=[]
    for f in visible:
        if f.kind==190:
            road_px.update(line(project(f.a,center,turn,extent),project(f.b,center,turn,extent)))
        else:
            anchor=project(f.b,center,turn,extent)
            q={(x,y) for x,y in glyphs(f.label,anchor) if 0<=x<W and 0<=y<H}
            title_px.update(q)
            labels.append(dict(text=f.label.decode("ascii"),secondary_anchor=list(f.b),
                               pixel_anchor=list(anchor),pixels=len(q)))
    route_px, endpoint_px=set(),set()
    if route_strokes:
        require(l==3 and scale==200000 and isinstance(route_strokes,(tuple,list)) and
                2<=len(route_strokes)<=32,"route overlay needs a bounded diagnostic view")
        for a,b in route_strokes:
            route_px.update(line(project(a,center,turn,extent),project(b,center,turn,extent)))
        for e in (route_strokes[0][0],route_strokes[-1][-1]):
            x,y=project(e,center,turn,extent)
            endpoint_px.update((x+a,y+b) for a,b in ((-1,0),(0,-1),(0,0),(1,0),(0,1))
                               if 0<=x+a<W and 0<=y+b<H)
    for ps,color in ((road_px,ROAD),(route_px,ROUTE),(title_px,TITLE),(endpoint_px,END)):
        for x,y in ps:
            t=3*(y*W+x)
            plane[t:t+3]=bytes(color)
    png=encode_png(bytes(plane))
    return png,dict(scale=scale,slot_bit=bit,level=l,turn_degrees=turn*90,
                    camera=list(center),preview_extent=extent,road_pixels=len(road_px),
                    text_pixels=len(title_px),line_fragments=sum(f.kind==190 for f in visible),
                    labels=labels,sha256=sha(png),canvas=[W,H],
                    **({"route_pixels":len(route_px),"endpoint_marker_pixels":len(endpoint_px)} if route_strokes else {}))
