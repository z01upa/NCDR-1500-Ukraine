"""Compare exact stock shapes to a historic approach; not a native S8 result."""
from pathlib import Path
from hashlib import sha256
import ctypes as C
import json
import sys
from math import cos, isfinite, radians
import re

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


def project_shapes(shapes, *, target=b'EPSG:31370', origin=Q):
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
    original=lib.proj_create_crs_to_crs(None,b'EPSG:4326',target,None)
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
        return q[0]-origin[0],q[1]-origin[1]
    try:
        return [list(map(xy,shape)) for shape in shapes]
    finally:
        lib.proj_destroy(obj)


def stock_shapes(mp_path,rd_path,owners):
    """Decode selected independent RD owners without returning opaque words in reports."""
    mp,rd=mp_path.read_bytes(),rd_path.read_bytes()
    if (sha256(mp).hexdigest(),sha256(rd).hexdigest())!=(MP_PIN,RD_PIN):
        raise ValueError('known BNL stock pins required')
    n,rem=divmod(len(rd)-94,60)
    if rem or not owners or any(not 0<=i<n or
            rd[118+60*i:154+60*i].split(b'\0')[0]!=label for i,label in owners.items()):
        raise ValueError('unexpected named RD identity')
    nb=int.from_bytes(mp[86:90],'little')
    selected={}
    for block in range(nb):
        parcel=parcel_bytes(mp,block,nb)
        rows=[r for r in read(parcel,n,n) if r.rd in owners]
        if rows:
            selected[block]=parcel,rows
    results={i:[] for i in owners}
    for block,_,_,first in independent_blocks(mp_path):
        if block not in selected:
            continue
        parcel,rows=selected.pop(block)
        other=decode_mp0_polylines(parcel)
        if len(first)!=len(other):
            raise ValueError('reader shape count mismatch')
        for row in rows:
            edge=row.edge
            shape=first[edge]['points']
            if shape!=other[edge]['coordinates_integer']:
                raise ValueError('shape mismatch')
            results[row.rd].append(((block,edge),shape,row.word))
        if not selected:
            break
    if selected or any(not v for v in results.values()):
        raise ValueError('incomplete candidate shapes')
    return results


def compare(mp_path,rd_path,project=project_shapes):
    rows=next(iter(stock_shapes(mp_path,rd_path,{141945:b'DOOMAN'}).values()))
    shapes_by_slot={slot:shape for slot,shape,_ in rows}
    indices=sorted(shapes_by_slot)
    if len(rows)!=9 or len(indices)!=6 or len({p for p,_ in indices})!=1:
        raise ValueError('unexpected S8 owner distribution')
    shapes=[shapes_by_slot[i] for i in indices]
    words={}
    for slot,_,word in rows:
        words.setdefault(word,set()).add(slot)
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


# Exact public address identities; centroid snapshots are modern context only.
DELFT={
    '60':(357935,'Bagijnhof','0503200000039816'),
    '84':(357935,'Bagijnhof','0503200000041963'),
    '95':(357959,'Oude Delft','0503200000109243'),
    '194':(357959,'Oude Delft','0503200000039972'),
    '210':(357959,'Oude Delft','0503200000039983'),
}


def delft_screen(mp_path,rd_path,directory):
    data=stock_shapes(mp_path,rd_path,{357935:b'BAGIJN',357959:b'OUDE DELFT'})
    stats={}
    winners={}
    sources={}
    for number,(owner,street,identity) in DELFT.items():
        raw=(directory/(number+'.json')).read_bytes()
        matches=[row for row in json.loads(raw)['response']['docs'] if
                 row.get('type')=='adres' and row.get('straatnaam')==street
                 and row.get('woonplaatsnaam')=='Delft' and row.get('huis_nlt')==number
                 and row.get('nummeraanduiding_id')==identity]
        if len(matches)!=1:
            raise ValueError('public centroid identity missing or ambiguous')
        match=re.fullmatch(r'POINT\((-?[0-9.]+) (-?[0-9.]+)\)',matches[0]['centroide_ll'])
        if match is None:
            raise ValueError('wrong public centroid form')
        x,y=map(float,match.groups())
        if not(4<x<5 and 51<y<53):
            raise ValueError('centroid outside Delft control envelope')
        sx=111320*cos(radians(y))
        sy=111220
        shapes={slot:shape for slot,shape,_ in data[owner]}
        ranked=sorted((separation((0,0),[((lon/100000-x)*sx,(lat/100000-y)*sy) for lon,lat in shape]),slot)
                      for slot,shape in shapes.items())
        if len(ranked)<2:
            raise ValueError('not a discriminating control')
        winners[number]=ranked[0][1]
        stats[street+' '+number]=dict(stock_s8_rows=len(data[owner]),physical_curves=len(shapes),
             nearest_m=round(ranked[0][0],2),next_m=round(ranked[1][0],2))
        sources[street+' '+number]=dict(public_address_id=identity,pdok_response_sha256=sha256(raw).hexdigest())
    return dict(scope='CURRENT_CIVIC_CENTROID_GEOMETRY_SCREEN_NOT_STOCK_OBSERVATION',
                results=stats,sources=sources,oude_delft_194_and_210_same_nearest_curve=winners['194']==winners['210'],
                historical_approach_confirmed=False,native_s8_evidence=False,release='NO_GO')


if __name__=='__main__':
    import argparse
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('mp0',type=Path)
    cli.add_argument('rd',type=Path)
    cli.add_argument('--delft-pdok',type=Path)
    a=cli.parse_args()
    result=delft_screen(a.mp0,a.rd,a.delft_pdok) if a.delft_pdok else compare(a.mp0,a.rd)
    print(json.dumps(result,sort_keys=True,indent=2))
