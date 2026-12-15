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
