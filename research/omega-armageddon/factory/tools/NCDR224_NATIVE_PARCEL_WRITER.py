"""Emit only verified S0 sections; deliberately refuse full parcel serialization."""
import struct

def encode_s0_runs(runs):
    out=bytearray()
    for coords in runs:
        if not 1<=len(coords)<=65536:raise ValueError("bad run count")
        out+=struct.pack("<Hii",len(coords)-1,*coords[0])
        for (x,y),(nx,ny) in zip(coords,coords[1:]):
            if not 0<=nx-x<=65535 or not -32768<=ny-y<=32767:raise ValueError("unencodable S0 delta")
            out+=struct.pack("<Hh",nx-x,ny-y)
    return bytes(out)

def new_s0(points):
    points=list(points)
    if not points or len(points)>65535 or len(points)!=len(set(points)):
        raise ValueError("empty, oversized, or collision without an explicit topology rule")
    if points!=sorted(points):raise ValueError("S0 input must be sorted")
    runs=[]
    for x,y in points:
        if not (-18000000<=x<=18000000 and -9000000<=y<=9000000): raise ValueError("invalid fixed-point position")
        if not runs or not (0<=x-runs[-1][-1][0]<=65535 and -32768<=y-runs[-1][-1][1]<=32767):
            runs.append([])
        runs[-1].append((x,y))
    return encode_s0_runs(runs)

def serialize_parcel(*args,**kwargs):
    raise ValueError("BLOCKED_SERIALIZATION: no proven new-edge direction/access/class mapping, required S4/S5 ancillary fields")

def build_isolated_three_node_fixture(s0_bytes, endpoints, *, purpose):
    """Structural S4/S5 research fixture ONLY. Never called by serialize_parcel."""
    from hashlib import sha256
    if purpose!="EXPERIMENTAL_STRUCTURAL_FIXTURE":
        raise ValueError("fixture is not a production parcel")
    if sha256(s0_bytes).hexdigest()!="f60ec7075071211d9698cb3fe3450b15ed8af673865e1b1632beacc14b2a2953":
        raise ValueError("wrong verified Dnipro S0 input")
    if tuple(map(tuple,endpoints))!=((2,1),(1,0)):
        raise ValueError("wrong pinned OSM endpoint manifest")
    incidence=[[],[],[]]
    s5=bytearray()
    for eid,(a,b) in enumerate(endpoints):
        incidence[a].append((eid,0))
        incidence[b].append((eid,1))
        # 0=local endpoints and test lookup index 0; ancillary u16 zero is a
        # fixture sentinel, FF/FF set every selectable bit in the mask consumer,
        # length operand 1 is a positive test sentinel with no physical units.
        s5.extend(struct.pack("<HHBBHHI",0,0,255,255,a,b,1))
    s4=bytearray()
    for incidences in incidence:
        mask=sum(side<<i for i,(_,side) in enumerate(incidences))
        s4.append(len(incidences)|(mask<<4))
        s4.append(0) # experimental ancillary-field value; not a production rule
        s4+=struct.pack("<4H",*([e for e,_ in incidences]+[0]*(4-len(incidences))))
    parts=[s0_bytes,b"",b"",b"",bytes(s4),bytes(s5)]+[b""]*5
    counts=[3,0,0,0,3,2,0,0,0,0,0]
    directory=bytearray(); pos=46
    for data,n in zip(parts,counts):
        directory+=struct.pack("<HH",pos,n)
        pos+=len(data)
    directory+=struct.pack("<H",len(parts[-1]))
    return bytes(directory)+b"".join(parts),bytes(s4),bytes(s5)
