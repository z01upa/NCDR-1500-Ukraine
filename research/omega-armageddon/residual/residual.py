"""Author-only equal-XY S5 control; does not enable any map writer."""
import argparse
from collections import Counter
from decimal import Decimal
import hashlib
import json
from math import cos, hypot, radians, sin, sqrt
from pathlib import Path
import struct
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"factory"))
from osm_lab import derive
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import container
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify

SOURCE_PIN="b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52"
STOCK_PIN="5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"


def need(test, what):
    if not test:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def quantize(point):
    return tuple(round(c*100000) for c in point)


def provenance(a,b):
    need(quantize(a)==quantize(b),"endpoints do not collapse on current grid")
    # Differential WGS84 metric at midpoint, suitable for this pinned
    # submetre residual, never converted to a native length field.
    lon0,lat0=a
    lon1,lat1=b
    lat=radians(float((lat0+lat1)/2))
    e2=6.6943799901413165e-3
    z=1-e2*sin(lat)**2
    dx=6378137/sqrt(z)*cos(lat)*radians(float(lon1-lon0))
    dy=6378137*(1-e2)/(z**1.5)*radians(float(lat1-lat0))
    value=hypot(dx,dy)
    return ("SOURCE_DEGENERATE" if a==b else "POSITIVE_SOURCE_DISTANCE"),value


def fixture(end_slot=1, raw_s5_word=1):
    # Sentinel 1 is from the detached test profile, not an encoding of
    # the synthetic source distance and not a copied OEM flag profile.
    xy=[(100000,100000)]*2
    s4=struct.pack("<BB4HBB4H",1,0,0,0,0,0,17,0,0,0,0,0)
    s5=struct.pack("<HHBBHHI",0,0,255,255,0,end_slot,raw_s5_word)
    sections=[encode_s0_runs([xy]),b"",b"",b"",s4,s5]+[b""]*5
    count=[2,0,0,0,2,1]+[0]*5
    index=b"".join(struct.pack("<HH",46+sum(map(len,sections[:i])),c) for i,c in enumerate(count))
    return index+bytes(2)+b"".join(sections)


def independently_check_fixture(raw):
    g=read(raw)
    need(set(g["nodes"])=={0,1},"a physical head disappeared")
    e,=g["edges"]
    need(e["ends"]==[(False,0),(False,1)],"not ordered distinct local heads")
    need(g["coordinates"][0]==g["coordinates"][1],"control does not collapse")
    need(e["length_word"]>0,"not a positive reserved synthetic word")
    blob,_=container({"lab":((100000,100000,100000,100000),raw)})
    try:
        verify(blob,lab_long_s4=True,lab_coincident_s0=True)
    except ValueError as exc:
        need(str(exc)=="collapsed edge","unexpected full-verifier rejection")
    else:
        raise ValueError("unchanged city verifier unexpectedly admitted equal-edge fixture")
    return sha(raw)


def audit(source,census):
    need(sha(source)==SOURCE_PIN,"unpinned source")
    need(census["reference_sha256"]==STOCK_PIN and census["counts"]["local_distinct_head_equal_xy_positive_word"]==10,
         "unpinned or wrong original control census")
    _,_,_,m=derive(source,lab_long_s4=True,lab_coincident_s0=True)
    skipped=m["excluded_segments"]
    need(len(skipped)==61 and all(r[2]=="zero_quantized_length" for r in skipped),"wrong residual")
    root=ET.fromstring(source)
    nodes={int(n.attrib["id"]):tuple(Decimal(n.attrib[k]) for k in ("lon","lat")) for n in root.findall("node")}
    remaining={(k,o) for k,o,_ in skipped}
    by_way=defaultdict_offsets(remaining)
    states=Counter()
    positives=[]
    for w in root.findall("way"):
        ids=by_way.pop(int(w.attrib["id"]),[])
        if not ids:
            continue
        ref=[int(r.attrib["ref"]) for r in w.findall("nd")]
        for o in ids:
            a,b=ref[o:o+2]
            need(a!=b,"same source node ID unexpectedly in residual")
            status,metres=provenance(nodes[a],nodes[b])
            states[status]+=1
            if status=="POSITIVE_SOURCE_DISTANCE":
                need(0<metres<1,"residual exceeds bounded metric model")
                positives.append(metres)
    need(not by_way and states=={"SOURCE_DEGENERATE":1,"POSITIVE_SOURCE_DISTANCE":60},"residual/source mismatch")
    return dict(source_sha256=SOURCE_PIN,stock_sha256=STOCK_PIN,states=dict(states),
                min_positive_mm=round(1000*min(positives),3),max_positive_mm=round(1000*max(positives),3),
                distance_method="Midpoint differential WGS84 metric; no inferred native scale",
                fixture_sha256=independently_check_fixture(fixture()),
                synthetic_parcel_equal_edge_decoded=True,full_city_verifier_allows_equal_edge=False,
                encoded_city_edges=0,release="NO_GO")


def defaultdict_offsets(keys):
    output={}
    for k,o in keys:
        output.setdefault(k,[]).append(o)
    return output


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("stock_census",type=Path)
    args=parser.parse_args()
    print(json.dumps(audit(args.source.read_bytes(),json.loads(args.stock_census.read_bytes())),
                     indent=2,sort_keys=True))
