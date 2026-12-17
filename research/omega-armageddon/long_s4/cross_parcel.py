"""End-to-end long-S4 boundary fixture wired to the opt-in lab linker."""
import struct
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import parcel_bytes, container
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify
from topology_fixture import A,B,EDGES,check

# Both logical heads have degree 7, and share one edge copied across two parcels.
MODEL=EDGES

def raw_for(parcel, omitted=None):
    ids=sorted({n for pair in MODEL.values() for n in pair if n[0]==parcel})
    remote=B if parcel==0 else A
    roster=[i for i,pair in MODEL.items() if any(n[0]==parcel for n in pair) and i!=omitted]
    if omitted is not None:
        ids=sorted({n for i in roster for n in MODEL[i] if n[0]==parcel})
    xy=lambda n:(100+n[0]*200+n[1]*2,100+n[1])
    edges=[tuple((False,ids.index(n)) if n in ids else (True,0) for n in MODEL[i]) for i in roster]
    coords=list(map(xy,ids))
    return (min(x for x,y in coords), min(y for x,y in coords), max(x for x,y in coords),max(y for x,y in coords)), parcel_bytes(coords,[xy(remote)],edges,lab_long_s4=True), roster, xy(A if parcel==0 else B)

def corrupt_head_side(raw):
    dec=read(raw)
    (head,)= [i for i,n in dec['nodes'].items() if len(n['refs'])==7]
    s4=struct.unpack_from('<H',raw,16)[0]
    data=bytearray(raw)
    data[s4+head*10+1]^=1  # flip orientation for first long-head ordinal
    return bytes(data)

def actual_for(raw,roster,xy):
    dec=read(raw)
    return [(roster[eid],side) for eid,e in enumerate(dec['edges'])
            for side,(foreign,node) in enumerate(e['ends'])
            if not foreign and dec['coordinates'][node]==xy]

def build(omit=None, bad_side=False):
    boxes={}
    observed={}
    for parcel, key in enumerate((A,B)):
        rect, raw, roster, xy=raw_for(parcel,omit if parcel==0 else None)
        if parcel==0 and bad_side:
            raw=corrupt_head_side(raw)
        boxes[parcel]=(rect,raw)
        if not bad_side:
            observed[key]=actual_for(raw,roster,xy)
    blob,_=container(boxes)
    return blob,observed
