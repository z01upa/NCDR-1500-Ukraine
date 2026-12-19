"""Independent held FEA decoder and caller-owned source comparison."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import struct
import zlib

# Do not import the writer or the MF005 codec: independent wire traversal.
LAYOUT = (4,3,2,4)
INFLECT = (-18_000_000, -18_000_000)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


@dataclass(frozen=True)
class Row:
    level: int
    cell: int
    index: int
    kind: int
    subtype: int
    mask: int
    points: tuple
    raw: bytes


def _payload(stored, length):
    need(0 < len(stored) <= length <= 1_000_000, "bad cell length")
    if len(stored) == length:
        return stored
    try:
        gate = zlib.decompressobj()
        plain = gate.decompress(stored,length+1)
    except zlib.error as err:
        raise ValueError("bad compressed payload") from err
    need(gate.eof and not gate.unused_data and not gate.unconsumed_tail and len(plain)==length, "non-exact cell inflate")
    return plain


def _shapes(flat):
    # Native substitutes some intermediate points, retaining the delta base.
    result = []
    active = []
    for k, val in enumerate(flat):
        is_marker = 0 < k < len(flat)-1 and (
            flat[k-1] == val or (k >= 2 and flat[k-2] == flat[k-1] and flat[k+1] == val))
        if is_marker:
            if active:
                result.append(tuple(active))
                active.clear()
        else:
            need(val[0] != INFLECT[0] and val[1] != INFLECT[1], "author marker in real geometry")
            active.append(val)
    if active:
        result.append(tuple(active))
    return tuple(result)


def verify(data):
    """Byte-readback: all four catalogues, physical spans, and record ownership."""
    need(len(data)>=404 and data[:88]==bytes(88), "not a disabled FEA prefix")
    h = struct.unpack_from(">III",data,88)
    need(h[0]==4, "wrong count")
    width = 10
    levels = []
    results = []
    spans = []
    directory, physical_max, logical_max = 404, 0, 0
    all_keys = []
    for level, expected_slots in enumerate(LAYOUT):
        d = 100+76*level
        west,south,east,north,sx,sy,nx,ny,branch,slots = struct.unpack_from(">10i",data,d)
        need(west < east and south < north and min(sx,sy)>1 and min(nx,ny)>0 and nx*ny<=500_000
             and east==west+sx*nx-1 and north==south+sy*ny-1, "bad declared grid")
        need(slots==expected_slots and branch==(190 if level else 0), "wrong LOD descriptor")
        all_keys.extend(struct.unpack_from(f">{slots}I",data,d+40))
        start, = struct.unpack_from(">I",data,d+72)
        end = start + (nx*ny+1)*width
        need(start==directory and start+width < end<=len(data), "cell directory extent")
        rowpairs = tuple(struct.iter_unpack(">IIH",data[start:end]))
        need(rowpairs[0][0]==end and rowpairs[-1][1:]==(0,0), "bad first/sentinel rows")
        counts = Counter()
        for i, ((a, logical, count),(b,_,_)) in enumerate(zip(rowpairs,rowpairs[1:])):
            need(end<=a<=b<=len(data), "bad cell addressing")
            spans.append((level,i,a,b,logical,count))
            if a==b:
                need(logical==count==0, "empty cell extent")
                counts["empty"]+=1
                continue
            need(count>0, "unindexed payload")
            q = _payload(data[a:b],logical)
            counts["raw" if b-a==logical else "zlib"]+=1
            west_c, south_c = west+(i%nx)*sx, south+(i//nx)*sy
            east_c, north_c = min(east,west_c+sx), min(north,south_c+sy)
            closed = lambda p: west_c<=p[0]<=east_c and south_c<=p[1]<=north_c
            pos=0
            for j in range(count):
                need(pos+18<=logical, "truncated record header")
                kind, flags, subtype, npoints, ax,ay,mask = struct.unpack_from(">BBHiiiB",q,pos)
                need(level>0 and 0<mask<1<<expected_slots and 2<=npoints<=4096, "invalid authored wire row")
                cut=q.find(b"\0",pos+17,min(pos+52,logical))
                need(cut>=0, "missing bounded label terminator")
                label=q[pos+17:cut]
                geom=cut+1
                need(geom+8<=logical, "truncated absolute geometry")
                at=struct.unpack_from(">ii",q,geom)
                if kind==190:
                    profile = (
                        (),
                        ((258,1),(514,3),(768,7),(769,7),(1024,7),(1025,7)),
                        ((768,1),(769,1),(1024,2),(1024,3),(1025,2),(1025,3)),
                        ((1024,2),(1024,3),(1025,3)),
                    )
                    need(flags==2 and (subtype,mask) in profile[level] and not label and (ax,ay)==at,
                         "wrong line profile")
                    finish=geom+4+4*npoints
                    need(finish<=logical, "truncated delta row")
                    flat=[at]
                    for dx,dy in struct.iter_unpack(">hh",q[geom+8:finish]):
                        a0,b0=flat[-1]
                        flat.append((a0+dx,b0+dy))
                    paths=_shapes(flat)
                    need(paths and all(len(p)>=2 and all(closed(t) for t in p) for p in paths),
                         "readback geometry outside closed owner or empty stroke")
                    counts["line_runs"] +=len(paths)
                    counts["observed_markers"]+=npoints-sum(map(len,paths))
                elif kind==195:
                    finish=geom+16
                    need(flags==7 and subtype==0 and npoints==2 and label.rstrip(b" ") and
                         all(32<=c<=126 for c in label) and finish<=logical and at==(ax,ay) and
                         q[geom:geom+8]==q[geom+8:finish] and
                         (at[0]-west)//sx==i%nx and (at[1]-south)//sy==i//nx,
                         "wrong held label/owner")
                    paths=(at,label)
                else:
                    raise ValueError("unknown compiled geometry kind")
                results.append(Row(level,i,j,kind,subtype,mask,paths,q[pos:finish]))
                counts[f"kind_{kind}"]+=1
                pos=finish
            need(pos==logical, "unconsumed physical cell bytes")
            physical_max=max(physical_max,b-a);logical_max=max(logical_max,logical)
        need(level==0 or counts["kind_190"]>0, "coarse branch lacks drawable vectors")
        levels.append(dict(counts))
        directory=rowpairs[-1][0]
    need(directory==len(data) and (logical_max,physical_max)==h[1:], "bad tail or global maxima")
    need(len(set(all_keys))==13 and all(k>13 for k in all_keys), "duplicate or invalid scale key")
    return results, spans, dict(sha256=sha256(data).hexdigest(), totals=levels,
            all_record_bytes_consumed=True, independent_binary_readback=True)
