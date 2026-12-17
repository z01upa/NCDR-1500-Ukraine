"""Checked laboratory CID assets. No native file offsets, firmware or programming."""
import copy
from hashlib import sha256
import io
import json
import re
import unicodedata
from pathlib import Path

HERE=Path(__file__).resolve().parent
SCHEMA='omega-cid-1bit-v1'
PALETTE='omega-cid-lab-palette-1'
LETTERS='АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ'
UA=set(LETTERS+LETTERS.lower())
ROLES=('background','foreground','warning','frame','accent')

def unique(rows):
    d=dict(rows)
    if len(d)!=len(rows):raise ValueError('duplicate JSON key')
    return d
def loads(raw):
    return json.loads(raw,object_pairs_hook=unique)
def dumps(value):
    return (json.dumps(value,sort_keys=True,ensure_ascii=False,indent=2)+'\n').encode()
def read(path,limit=131072):
    p=Path(path)
    if p.is_symlink() or not p.is_file() or not 0<p.stat().st_size<=limit:
        raise ValueError('expected small regular local resource')
    raw=p.read_bytes()
    if not 0<len(raw)<=limit:raise ValueError('resource changed while reading')
    return raw
def write(path,content,suffix):
    p=Path(path)
    if p.suffix.lower()!=suffix:raise ValueError('wrong laboratory output suffix')
    with p.open('xb') as f:f.write(content)

def one(c):
    return type(c) is str and len(c)==1 and unicodedata.category(c)[0]!='C'
def validate_font(doc,*,full=False):
    if (type(doc) is not dict or set(doc)!={'schema','width','height','glyphs'} or
        (doc['schema'],doc['width'],doc['height'])!=(SCHEMA,5,9) or
        type(doc['glyphs']) is not dict or not 1<=len(doc['glyphs'])<=512):
        raise ValueError('only 5×9 laboratory font JSON is supported')
    for c,rows in doc['glyphs'].items():
        if not one(c) or type(rows) is not list or len(rows)!=9 or any(type(x) is not int or not 0<=x<32 for x in rows):
            raise ValueError('invalid glyph ID or five-bit rows')
    if full and any(c not in doc['glyphs'] or not any(doc['glyphs'][c]) for c in UA):
        raise ValueError('a Ukrainian letter is missing or blank')
    return doc
def author_font():
    glyphs={}
    for line in (HERE/'glyph_rows.txt').read_text(encoding='utf-8').splitlines():
        if not line or line.startswith('#'):continue
        k,*v=line.split()
        if k in glyphs:raise ValueError('duplicate author glyph')
        glyphs[k]=[int(x,16) for x in v]
    return validate_font(dict(schema=SCHEMA,width=5,height=9,glyphs=glyphs),full=True)
def set_pixel(doc,c,x,y,v):
    validate_font(doc)
    if (c not in UA or c not in doc['glyphs'] or type(x) is not int or type(y) is not int
            or not (0<=x<5 and 0<=y<9) or type(v) is not bool):
        raise ValueError('only an existing Ukrainian glyph may be edited; x0–4 y0–8')
    amended=copy.deepcopy(doc)
    bit=16>>x
    rows=amended['glyphs'][c]
    rows[y]=rows[y]|bit if v else rows[y]&~bit
    if not any(rows):raise ValueError('cannot blank a Ukrainian glyph')
    return amended

def export_bdf(doc):
    g=validate_font(doc)['glyphs']
    lines=['STARTFONT 2.1','FONT -OMEGA-Author-Medium-R-Normal--9-90-75-75-C-60-ISO10646-1',
           'SIZE 9 75 75','FONTBOUNDINGBOX 5 9 0 -1','STARTPROPERTIES 4','FONT_ASCENT 8','FONT_DESCENT 1',
           'CHARSET_REGISTRY "ISO10646"','CHARSET_ENCODING "1"',
           'ENDPROPERTIES',f'CHARS {len(g)}']
    for ch,bits in sorted(g.items(),key=lambda i:ord(i[0])):
        p=ord(ch)
        lines.extend((f'STARTCHAR U{p:04X}',f'ENCODING {p}','SWIDTH 640 0','DWIDTH 6 0','BBX 5 9 0 -1','BITMAP'))
        lines.extend(f'{x<<3:02X}' for x in bits)
        lines.append('ENDCHAR')
    lines.append('ENDFONT')
    return ('\n'.join(lines)+'\n').encode('ascii')

def import_bdf(raw):
    lines=raw.decode('ascii').splitlines()
    if (len(raw)>131072 or not lines or lines[0]!='STARTFONT 2.1' or lines[-1]!='ENDFONT'
            or lines.count('FONTBOUNDINGBOX 5 9 0 -1')!=1):
        raise ValueError('not a supported Unicode 5×9 BDF profile')
    chars=[i for i,v in enumerate(lines) if v.startswith('CHARS ')]
    if len(chars)!=1:raise ValueError('BDF count is missing or ambiguous')
    begin=chars[0]
    n=int(lines[begin][6:])
    if not 1<=n<=512 or len(lines)!=begin+2+16*n:raise ValueError('BDF extent')
    g={}
    for off in range(begin+1,len(lines)-1,16):
        v=lines[off:off+16]
        if (not v[0].startswith('STARTCHAR ') or not re.fullmatch(r'ENCODING \d{1,7}',v[1])
                or v[2:6]!=['SWIDTH 640 0','DWIDTH 6 0','BBX 5 9 0 -1','BITMAP'] or v[15]!='ENDCHAR'):
            raise ValueError('BDF metrics or encoding differ')
        cp=int(v[1][9:])
        if not 0<=cp<=0x10ffff or not one(chr(cp)) or chr(cp) in g:
            raise ValueError('duplicate or unassigned Unicode scalar')
        rows=[]
        for s in v[6:15]:
            if not re.fullmatch('[0-9a-fA-F]{2}',s) or int(s,16)&7:raise ValueError('BDF unused bits are nonzero')
            rows.append(int(s,16)>>3)
        g[chr(cp)]=rows
    return validate_font(dict(schema=SCHEMA,width=5,height=9,glyphs=g))

def contrast(color1,color2):
    def luminance(c):
        s=[int(c[i:i+2],16)/255 for i in (1,3,5)]
        y=[a/12.92 if a<=.04045 else ((a+.055)/1.055)**2.4 for a in s]
        return sum(a*b for a,b in zip(y,(.2126,.7152,.0722),strict=True))
    a,b=sorted(map(luminance,(color1,color2)))
    return (b+.05)/(a+.05)

def validate_palette(p):
    if type(p) is not dict or set(p)!={'schema','day','night'} or p['schema']!=PALETTE:
        raise ValueError('expected two independent laboratory palettes')
    for k in ('day','night'):
        v=p[k]
        if type(v) is not dict or set(v)!=set(ROLES) or any(type(c) is not str or not re.fullmatch('#[A-Fa-f0-9]{6}',c) for c in v.values()):
            raise ValueError('invalid role or RGB color')
        if min(contrast(v[c],v['background']) for c in ('foreground','warning'))<4.5:
            raise ValueError('text and warning require 4.5:1 minimum contrast in this prototype')
    return p
def palette_default():
    return validate_palette({'schema':PALETTE,
           'day':dict(zip(ROLES,('#10262B','#E8FAF0','#FFD388','#668088','#77EBC4'),strict=True)),
           'night':dict(zip(ROLES,('#210F0A','#FFE1BA','#FFD388','#906B56','#FDA569'),strict=True))})
def palette_set(p,mode,role,color):
    validate_palette(p)
    if mode not in ('day','night') or role not in ROLES:raise ValueError('unknown palette or role')
    out=copy.deepcopy(p)
    out[mode][role]=color.upper()
    return validate_palette(out)

def logo_prepare(raw):
    try:from PIL import Image
    except ImportError as e:raise ValueError('Pillow required for graphics') from e
    with Image.open(io.BytesIO(raw),formats=['PNG']) as src:
        if src.size!=(166,166) or getattr(src,'n_frames',1)!=1 or 'transparency' in src.info:
            raise ValueError('only static opaque 166×166 PNG')
        rgba=src.convert('RGBA')
        pixels=list(rgba.get_flattened_data() if hasattr(rgba,'get_flattened_data') else rgba.getdata())
    if any(a!=255 for _,_,_,a in pixels):raise ValueError('alpha not supported')
    colors=sorted({(r,g,b) for r,g,b,_ in pixels})
    if not 1<=len(colors)<=255:raise ValueError('limit 255 used colors; no auto quantization')
    table={c:i for i,c in enumerate(colors)}
    out=Image.new('P',(166,166))
    out.putpalette([v for c in colors for v in c])
    out.putdata([table[(r,g,b)] for r,g,b,_ in pixels])
    f=io.BytesIO();out.save(f,format='PNG',optimize=False,compress_level=9)
    return f.getvalue(),len(colors)

def digest(b):return sha256(b).hexdigest()
