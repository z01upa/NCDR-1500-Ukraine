"""Compare exact stock shapes to a historic approach; not a native S8 result."""
from pathlib import Path
from hashlib import sha256
import ctypes as C
import json
import sys
from math import isfinite

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT.parent/'geometry_breakthrough'),str(ROOT/'transport_source'),str(ROOT/'s8')]
from decoder import decode_mp0_polylines
from independent_verify import independent_blocks
from stock_metric import parcel_bytes
from contract import read
from observe import separation

MP_PIN='5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'
RD_PIN='b29a7781ce0989b3beab49c2801010f83ba0b61b210937b9d911cc57556cc828'
Q=(68906,163173)  # Lambert72, visually interpreted 2008-12-29 ortho, not a survey.


def project_shapes(shapes):
    lib=C.CDLL('libproj.so.25')
    P,D=C.c_void_p,C.c_double
    class Coord(C.Union):
        _fields_=[('v',D*4)]
    lib.proj_create_crs_to_crs.argtypes=[P,C.c_char_p,C.c_char_p,P]
    lib.proj_create_crs_to_crs.restype=P
    lib.proj_normalize_for_visualization.argtypes=[P,P]
    lib.proj_normalize_for_visualization.restype=P
    lib.proj_trans.argtypes=[P,C.c_int,Coord]
    lib.proj_trans.restype=Coord
    lib.proj_destroy.argtypes=[P]
    lib.proj_destroy.restype=P
    original=lib.proj_create_crs_to_crs(None,b'EPSG:4326',b'EPSG:31370',None)
    if not original:
        raise ValueError('missing EPSG transformation')
    obj=lib.proj_normalize_for_visualization(None,original)
    lib.proj_destroy(original)
    if not obj:
        raise ValueError('could not normalize axis order')
    def xy(p):
        tmp=Coord()
        tmp.v[:]=(p[0]/100000,p[1]/100000,0,0)
        q=lib.proj_trans(obj,1,tmp).v
        if not isfinite(q[0]) or not isfinite(q[1]):
            raise ValueError('coordinate projection failed')
        return q[0]-Q[0],q[1]-Q[1]
    try:
        return [list(map(xy,shape)) for shape in shapes]
    finally:
        lib.proj_destroy(obj)


def compare(mp_path,rd_path,project=project_shapes):
    mp,rd=mp_path.read_bytes(),rd_path.read_bytes()
    if (sha256(mp).hexdigest(),sha256(rd).hexdigest())!=(MP_PIN,RD_PIN):
        raise ValueError('known BNL stock pins required')
    n,rem=divmod(len(rd)-94,60)
    owners=[i for i in range(n) if rd[118+60*i:154+60*i].split(b'\0')[0]==b'DOOMAN']
    if rem or len(owners)!=1:
        raise ValueError('unexpected named RD identity')
    nb=int.from_bytes(mp[86:90],'little')
    selected={}
    for block in range(nb):
        parcel=parcel_bytes(mp,block,nb)
        rows=[r for r in read(parcel,n,n) if r.rd==owners[0]]
        if rows:
            selected[block]=parcel,rows
    if len(selected)!=1:
        raise ValueError('unexpected S8 owner distribution')
    shapes,words,indices=[],{},[]
    for block,_,_,first in independent_blocks(mp_path):
        if block not in selected:
            continue
        parcel,rows=selected.pop(block)
        other=decode_mp0_polylines(parcel)
        if len(rows)!=9 or len(first)!=len(other):
            raise ValueError('reader or S8 count mismatch')
        indices=sorted({row.edge for row in rows})
        for edge in indices:
            if first[edge]['points']!=other[edge]['coordinates_integer']:
                raise ValueError('shape mismatch')
            shapes.append(first[edge]['points'])
        for r in rows:
            words.setdefault(r.word,set()).add(r.edge)
        break
    if selected or len(shapes)!=6:
        raise ValueError('incomplete candidate shapes')
    lines=project(shapes)
    full=[separation((0,0),line) for line in lines]
    nearest=min(range(len(full)),key=full.__getitem__)
    duplicates=set().union(*(edges for edges in words.values() if len(edges)>1))
    nearest_chord=separation((0,0),[lines[nearest][0],lines[nearest][-1]])
    return dict(scope='PHYSICAL_GEOMETRY_CANDIDATE_ONLY',release='NO_GO',
                stock_points_selected=False,native_s8_evidence=False,stock_rd_sha256=RD_PIN,
                stock_mp0_sha256=MP_PIN,shape_count=6,rows=9,
                closest_full_m=round(full[nearest],2),same_shape_chord_m=round(nearest_chord,2),
                next_full_m=round(sorted(full)[1],2),
                equal_word_curve_distances_m=sorted(round(full[i],2) for i,e in enumerate(indices) if e in duplicates))


if __name__=='__main__':
    _,mp,rd=sys.argv
    print(json.dumps(compare(Path(mp),Path(rd)),sort_keys=True,indent=2))
