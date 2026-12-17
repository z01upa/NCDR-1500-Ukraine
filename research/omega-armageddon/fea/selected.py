"""Explicit per-level FEA selection. Synthetic, not a device resource."""
from struct import pack_into, unpack_from
from cell_storage import Cell
from fea_records import encode
from level_frame import emit_level, validate
from inner_audit import audit
import scale_slots


def build(grids, scales, selections):
    """selections[level] contains (source ID, owner cell index, Feature)."""
    if len(grids)!=4 or len(scales)!=4 or len(selections)!=4:
        raise ValueError('four levels required')
    out = bytearray(404)
    plain = stored = 0
    for level, table in enumerate(scale_slots.encode(scales)):
        grid = grids[level]
        x,y,dx,dy,nx,ny = grid
        if min(dx,dy,nx,ny)<=0 or nx*ny>1000000:
            raise ValueError('synthetic grid')
        h = 100+76*level
        pack_into('>8i',out,h,x,y,x+nx*dx-1,y+ny*dy-1,dx,dy,nx,ny)
        out[h+36:h+56] = table
        pack_into('>I',out,h+72,len(out))
        buckets = [[] for _ in range(nx*ny)]
        seen = set()
        for key,owner,f in selections[level]:
            if key in seen or type(owner)!=int or not 0<=owner<len(buckets):
                raise ValueError('duplicate ID or invalid owner')
            if type(f.mask)!=int or not 0<f.mask<1<<len(scales[level]):
                raise ValueError('explicit mask outside synthetic scale slots')
            seen.add(key)
            buckets[owner].append(encode(f))
        cells = [Cell(b''.join(a),len(a)) for a in buckets]
        frame = emit_level(cells,len(out),level,grid)
        for i,c in enumerate(cells):
            start = unpack_from('>I',frame,i*10)[0]
            end = unpack_from('>I',frame,i*10+10)[0]
            plain = max(plain,len(c.plain))
            stored = max(stored,end-start)
        out.extend(frame)
    pack_into('>3I',out,88,4,plain,stored)
    result = bytes(out)
    validate(result)
    scale_slots.verify(result)
    audit(result,True)
    return result
