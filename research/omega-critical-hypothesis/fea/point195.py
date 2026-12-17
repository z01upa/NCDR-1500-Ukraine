"""Conservative guard for kind 195 in the observed three-original stock profile."""
from fea_records import Feature, encode, decode

def encode_point195(row, level):
    if (level not in (1,2,3) or row.kind!=195 or row.flags!=7 or not row.label or
            len(row.points)!=2 or row.points[0]!=row.points[1]):
        raise ValueError('outside observed original kind-195 point profile')
    buf=encode(row)
    if decode(buf)!=(row,len(buf)):raise ValueError('point round-trip mismatch')
    return buf
