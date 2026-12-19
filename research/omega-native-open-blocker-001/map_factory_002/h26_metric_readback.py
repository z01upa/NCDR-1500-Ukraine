"""Independent straight-only MP0 checker. Does not import any compiler or writer."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal as D, ROUND_HALF_EVEN, localcontext
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import iter_unpack, unpack_from
from xml.etree import ElementTree as ET
import zlib

MARKER = b"(*$SIEMENS&^)NO_GO"
HEADER = 114
CATALOGUE_ROW = 24
MAX_RAW = 65535
NDX = 46
MAX_S5 = 4096
PI = D("3.141592653589793238462643383279502884197169399375105820974944592307816406286")
HALF = D(".5")
EVIDENCE = "MF001_STRAIGHT_EMPIRICAL_LAB_ONLY"
SHORT = "MF001_STRAIGHT_2_3_LOCAL_READER_CONTROL_FULL_NAVIGATION_UNPROVEN"

H26_COMMIT = "0be0e2a960e89cdad8c0faa69f3219079fdc942f"
FACTORY_BASE = "1c937dffe827431830d9e3f531a2b9272e958f8d"
H26_PINS = {
    "source": "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741",
    "mp0": "824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642",
    "crosswalk": "1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7",
}
H26_COUNTS = {"parcels": 82, "logical_s5": 114653, "physical_s5": 116090,
              "source_heads": 106061, "reciprocal_pairs": 1437, "physical_s7": 44204,
              "logical_s7": 43374, "reciprocal_s7": 830}
H26_RECORDS = "ddc59a1ba63f0ae949e542567f1866fb32e7d113fcacaa1f8df24869520b739d"
KOSMICHNA_ID = "8f93b19215c11ecc4ce1a0bad9870dc2aefb1b721c4c492aeebf3bfa8df3d966"
KOSMICHNA_KEY = divmod(0x00050018, 4096)
KOSMICHNA_RD = 1106


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return sha256(data).hexdigest()


def canon(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def pretty(obj):
    return (json.dumps(obj, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")


def strict_json(data):
    def unique(pairs):
        d = dict(pairs)
        require(len(d) == len(pairs), "duplicate JSON key")
        return d

    def bad_constant(token):
        raise ValueError(f"nonfinite JSON token {token}")
    return json.loads(data, object_pairs_hook=unique, parse_constant=bad_constant)


def word(buf, offset, width=2, signed=False):
    require(0 <= offset <= len(buf)-width, "incomplete binary field")
    return int.from_bytes(buf[offset:offset+width], "little", signed=signed)


def decode_stream(buf, logical_size):
    if len(buf) == logical_size:
        return buf
    d = zlib.decompressobj()
    try:
        recovered = d.decompress(buf, logical_size + 1)
    except zlib.error as e:
        raise ValueError("invalid parcel zlib stream") from e
    require(d.eof and not d.unconsumed_tail and not d.unused_data and
            len(recovered) == logical_size, "wrong decoded extent or extra compressed bytes")
    return recovered


@dataclass(frozen=True)
class Edge:
    flags: int
    detail: bytes
    ends: tuple[tuple[bool, int], tuple[bool, int]]
    length: int


@dataclass(frozen=True)
class Parcel:
    extent: tuple[int, int, int]
    bbox: tuple[int, int, int, int]
    raw: bytes
    s5_word_offsets: tuple[int, ...]
    positions: tuple[tuple[int, int], ...]
    foreign: tuple[tuple[int, int], ...]
    heads: dict[int, dict[int, int]]
    edges: tuple[Edge, ...]
    names: dict[int, int]


@dataclass(frozen=True)
class Image:
    header: bytes
    aux: bytes
    physical_order: tuple[int, ...]
    parcels: tuple[Parcel, ...]
    plus90: int


def xy_section(data, count, signed_x):
    at, values = 0, []
    while at < len(data):
        n = word(data, at) + 1
        require(n <= count-len(values) and at+10+4*(n-1) <= len(data), "invalid coordinate run")
        x, y = unpack_from("<ii", data, at+2)
        at += 10
        values.append((x,y))
        for _ in range(n-1):
            x += word(data, at, signed=signed_x)
            y += word(data, at+2, signed=True)
            at += 4
            values.append((x,y))
    require(len(values) == count and (signed_x or all(a[0] <= b[0] for a,b in zip(values,values[1:]))),
            "coordinate section count/order")
    return tuple(values)


def parse_parcel(raw, extent, bbox, rd_count):
    require(NDX <= len(raw) <= MAX_RAW, "bad logical parcel extent")
    indexes = tuple(unpack_from("<HH", raw, k*4) for k in range(11))
    starts, n = zip(*indexes)
    require(starts[0] == NDX and starts[-1] + word(raw,44) == len(raw)
            and list(starts) == sorted(starts), "parcel section directory/extent")
    ranges = tuple(zip(starts, (*starts[1:],len(raw)), strict=True))
    for i in (1,3,6,8,9,10):
        require(ranges[i][0] == ranges[i][1] and not n[i], f"excluded section S{i} is populated")
    require(n[0] == n[4] and n[4] > 0 and 0 < n[5] <= MAX_S5, "invalid S4 or S5 count")
    require(all(ranges[k][1]-ranges[k][0] == stride*n[k] for k,stride in ((4,10),(5,14),(7,7))),
            "S4/S5/S7 stride mismatch")
    xy0 = xy_section(raw[slice(*ranges[0])],n[0],False)
    xy2 = xy_section(raw[slice(*ranges[2])],n[2],True)
    require(len(set(xy2))==len(xy2), "ambiguous S2 slot coordinates")
    xx,yy=zip(*xy0)
    require((min(xx),min(yy),max(xx),max(yy))==bbox, "catalogue bbox does not match primary X/Y")
    heads={}
    k=0
    while k < n[4]:
        q=starts[4]+10*k
        degree=raw[q]&15
        require(1 <= degree <= 7, "S4 head has invalid incidence degree")
        width=2 if degree >=5 else 1
        require(k+width <= n[4], "S4 continuation outside domain")
        if width==2:
            require(xy0[k]==xy0[k+1] and raw[q]==degree and not any(raw[q+2:q+4]),
                    "S4 continuation or flags inconsistent")
            j, mask = q+4, raw[q+1]
        else:
            require(raw[q+1]==0, "S4 compact reserved byte changed")
            j, mask = q+2, raw[q]>>4
        require(mask>>degree==0, "S4 incidence mask wider than degree")
        refs={word(raw,j+2*a): (mask>>a)&1 for a in range(degree)}
        require(len(refs)==degree and max(refs)<n[5] and not any(raw[j+2*degree:q+10*width]),
                "S4 refs repeated, out of domain or nonzero tail")
        heads[k]=refs
        k+=width
    seen={s:{} for s in heads}
    s2_seen=set()
    edges=[]
    offsets=[]
    for e in range(n[5]):
        q=starts[5]+14*e
        flags=word(raw,q)
        require((flags&0x8000)==0 and (flags&0x3000)!=0x3000,
                "shaped S5 flag or two external endpoints")
        pairs=[]
        for side,mask in enumerate((0x1000,0x2000)):
            foreign=bool(flags&mask)
            idx=word(raw,q+6+2*side)
            if foreign:
                require(idx<len(xy2), "S5 foreign S2 outside parcel")
                s2_seen.add(idx)
            else:
                require(idx in heads and e not in seen[idx], "S5 local S4 missing or self-loop")
                seen[idx][e]=side
            pairs.append((foreign,idx))
        offsets.append(q+10)
        edges.append(Edge(flags,raw[q+2:q+6],tuple(pairs),word(raw,q+10,4)))
    require(seen==heads and s2_seen==set(range(len(xy2))), "S4/S5 incidence or S2 usage differs")
    names={}
    last=-1
    for e,tag,rd in iter_unpack("<HBI", raw[slice(*ranges[7])]):
        require(last<e<n[5] and tag==0 and rd<rd_count, "S7 references an invalid, unsorted or repeated entity")
        names[e]=rd
        last=e
    return Parcel(extent,bbox,raw,tuple(offsets),xy0,xy2,heads,tuple(edges),names)


def parse_mp0(data, rd_count):
    require(data.startswith(MARKER) and len(data)>=HEADER
            and data[len(MARKER):86]==bytes(86-len(MARKER)), "not an inert NO_GO MP0 header")
    count=word(data,86,4)
    require(1 <= count <=128 and word(data,112)==count, "MP0 catalogue count")
    table_end=HEADER+CATALOGUE_ROW*count
    data_start=HEADER+28*count
    require(data_start < len(data), "MP0 catalogue crosses EOF")
    aux=data[table_end:data_start]
    require(not any(aux), "nonzero unresolved MP0 auxiliary catalogue")
    plus90=word(data,90,4)
    require(plus90 in (0,len(data)-data_start), "MP0 physical length declaration")
    desc=[unpack_from("<iiiiIHH",data,HEADER+i*CATALOGUE_ROW) for i in range(count)]
    order=tuple(sorted(range(count),key=lambda i:desc[i][4]))
    cursor=data_start
    for i in order:
        w,s,e,n,at,logical,packed=desc[i]
        require(w<=e and s<=n and at==cursor and NDX<=logical<=MAX_RAW and
                0<packed<=logical and at+packed<=len(data), "bad extent, gap, overlap, or parcel overflow")
        cursor += packed
    require(cursor==len(data), "unexpected trailing MP0 bytes")
    boxes=[d[:4] for d in desc]
    require(tuple(unpack_from("<iiii",data,94))==(min(x[0] for x in boxes),min(x[1] for x in boxes),
            max(x[2] for x in boxes),max(x[3] for x in boxes)), "MP0 root envelope mismatch")
    require(not any(max(a[0],b[0])<=min(a[2],b[2]) and max(a[1],b[1])<=min(a[3],b[3])
                    for i,a in enumerate(boxes) for b in boxes[:i]), "MP0 same-layer parcel catalogue overlaps")
    parcels=[]
    for box,(_,_,_,_,at,logical,packed) in zip(boxes,desc,strict=True):
        raw=decode_stream(data[at:at+packed],logical)
        parcels.append(parse_parcel(raw,(at,logical,packed),box,rd_count))
    return Image(data[:HEADER],aux,order,tuple(parcels),plus90)


@lru_cache(maxsize=131072)
def cos_midpoint(lat_i):
    """Independent decimal Maclaurin cosine. Called for nonnegative 1e-5° latitude only."""
    with localcontext() as ctx:
        ctx.prec=69
        r=PI/D(18000000)*D(lat_i)
        r2=-(r*r)
        s=t=D(1)
        k=0
        while abs(t)>D("1e-67"):
            k+=1
            t=t*r2/D((2*k-1)*2*k)
            s+=t
        return +s


def model(a,b):
    x0,y0=a
    x1,y1=b
    require(a!=b and -18000000<=min(x0,x1)<=max(x0,x1)<=18000000 and
            0<=min(y0,y1)<=max(y0,y1)<=9000000, "degenerate or out-of-domain straight geometry")
    dx,dy=abs(x0-x1),abs(y0-y1)
    require(dx<=373771 and dy<=158907, "straight deltas beyond calibrated eight-edition envelope")
    with localcontext() as ctx:
        ctx.prec=65
        a=D(dx)*D("6378137.0")*cos_midpoint((y0+y1)//2)
        b=D(dy)*D("6356752.3")
        t=(a*a+b*b).sqrt()*(PI/D(18000000))*(D(3937)/D(1200))
        result=int(t+HALF)
        margin=abs(t-D(int(t))-HALF)
        require(margin>D("1e-54"), "unqualified numerical half-unit boundary")
    require(2<=result<=812459, "ambiguous laboratory sentinel or length beyond calibrated envelope")
    return result,margin


def source_rows(blob, wanted_nodes, wanted_ways):
    require(b"<!DOCTYPE" not in blob.upper() and b"<!ENTITY" not in blob.upper(), "unsupported source XML declaration")
    parser=ET.iterparse(BytesIO(blob),events=("start","end"))
    _,root=next(parser)
    require(root.tag=="osm", "expected OSM XML")
    nodes,ways={},{}
    depth=1
    for event, elem in parser:
        if event=="start":
            depth+=1
            continue
        if depth==2:
            require(elem.tag!="remark", "incomplete OSM response")
            if elem.tag in ("node","way"):
                key=int(elem.attrib["id"])
                if elem.tag=="node":
                    x,y=(D(elem.attrib[k]) for k in ("lon","lat"))
                    require(key not in nodes and x.is_finite() and y.is_finite() and
                            abs(x)<=180 and abs(y)<=90, "invalid or repeated source node")
                    sx,sy=x*10**7,y*10**7
                    require(sx==int(sx) and sy==int(sy), "unexpected source coordinate precision")
                    # Historical H23 identity covers whole way including source
                    # vertices not retained as endpoints of the authored MP0.
                    nodes[key]=(int(sx),int(sy))
                if elem.tag=="way" and key in wanted_ways:
                    version=int(elem.attrib["version"])
                    refs=tuple(int(e.attrib["ref"]) for e in elem.findall("nd"))
                    tags=sorted((e.attrib["k"],e.attrib["v"]) for e in elem.findall("tag"))
                    require(key not in ways and version>0 and len(refs)>=2 and
                            len({k for k,_ in tags})==len(tags), "duplicate or invalid source way fingerprint")
                    ways[key]=(version,refs,tags)
            root.remove(elem)
        depth-=1
    require(wanted_nodes<=nodes.keys() and ways.keys()==wanted_ways, "source occurrence missing")
    ways_full={}
    for key,(version,refs,tags) in ways.items():
        require(all(n in nodes for n in refs), "whole-way provenance coordinate absent")
        way_geometry=sha(canon([[n,*nodes[n]] for n in refs]))
        way_tags=sha(canon(tags))
        ways_full[key]=(version,refs,way_geometry,way_tags)
    unit=D(100)
    snapped={node:tuple(int((D(value)/unit).to_integral_value(rounding=ROUND_HALF_EVEN))
                        for value in nodes[node]) for node in wanted_nodes}
    return snapped,ways_full


def _source_identity(values):
    return sha(canon(values))


def _check_body_identity(before,after):
    require(len(before.parcels)==len(after.parcels) and before.physical_order==after.physical_order
            and before.aux==after.aux, "parcel order/count or auxiliary catalogue changed")
    require(before.header[:90]==after.header[:90] and before.header[94:]==after.header[94:]
            and bool(before.plus90)==bool(after.plus90), "forbidden MP0 header changes")
    for old,new in zip(before.parcels,after.parcels,strict=True):
        require(old.bbox==new.bbox and old.extent[1]==new.extent[1]
                and old.s5_word_offsets==new.s5_word_offsets, "parcel geometry or logical offsets changed")
        rebuilt=bytearray(new.raw)
        for off in old.s5_word_offsets:
            rebuilt[off:off+4]=old.raw[off:off+4]
        require(rebuilt==old.raw, "decoded payload differs outside S5+10 length words")


def audit(source,before,after,cross_raw,repeat,*,pins=None,counts=None,rd_count=None,exact_h26=True):
    """All S5 and topology. The optional generic mode is library-only for authored tests."""
    expected_pins=H26_PINS if exact_h26 else pins
    expected=H26_COUNTS if exact_h26 else counts
    rd_count=2976 if exact_h26 else rd_count
    actual={"source":sha(source),"mp0":sha(before),"crosswalk":sha(cross_raw)}
    require(expected_pins==actual,"not the exact selected source, old MP0 and crosswalk")
    require(after==repeat and before!=after, "repeat bytes differ or output is the unchanged placeholder")
    old,new=parse_mp0(before,rd_count),parse_mp0(after,rd_count)
    if exact_h26:
        require(old.plus90==new.plus90==0, "H26 unresolved +90 must remain its frozen zero")
    _check_body_identity(old,new)
    c=strict_json(cross_raw)
    require(type(c) is dict and set(c)=={"summary","records"} and
            cross_raw==canon(c)+b"\n", "noncanonical crosswalk")
    rows=c["records"]
    s=c["summary"]
    ids=sha(canon(rows))
    require(type(rows) is list and len(rows)>0 and s==dict(schema="mp0-physical-crosswalk-v1",
        source_sha256=actual["source"],mp0_sha256=actual["mp0"],logical_edges=len(rows),
        source_heads=expected["source_heads"],physical_s5=expected["physical_s5"],
        reciprocal_pairs=expected["reciprocal_pairs"],records_sha256=ids,release="NO_GO",
        address_inference=False), "crosswalk metadata, shape or pins")
    if exact_h26:
        require(ids==H26_RECORDS, "not frozen H26 logical records")
    for row in rows:
        require(type(row) is list and len(row)==8 and all(type(v) is int for v in row[:4]),
                "bad crosswalk occurrence record")
    node_xy,ways=source_rows(source,{v for r in rows for v in r[2:4]},{r[0] for r in rows})
    positions,by_head,by_node={}, {}, {}
    s5_covered={}
    ids_seen=set()
    foreign_used=set()
    magnitudes=Counter()
    minimum_margin=D(1)
    controls=[]
    named_logical=reciprocal_named=0
    provenance=[]
    for w,i,a,b,forward,h0,h1,copies in rows:
        require(min(w,a,b)>0 and a!=b and i>=0 and type(forward) is bool and forward==(a<b)
                and (w,i) not in ids_seen, "invalid or repeated source identity")
        ids_seen.add((w,i))
        version,way,way_geometry,way_tags=ways[w]
        require(way[i:i+2]==(a,b), "crosswalk does not resolve adjacent source way nodes")
        endpoints=tuple(sorted((a,b)))
        keys=tuple(map(tuple,(h0,h1)))
        for n, (p,j) in zip(endpoints,keys,strict=True):
            require(type(p) is type(j) is int and 0<=p<len(old.parcels)
                    and j in old.parcels[p].heads and old.parcels[p].positions[j]==node_xy[n],
                    "source snap does not match the immutable S4 head")
            require(by_node.setdefault(n,(p,j))==(p,j) and by_head.setdefault((p,j),n)==n,
                    "source S4 identity alias")
            positions.setdefault(node_xy[n],set()).add((p,j))
        owners={p for p,_ in keys}
        require(type(copies) is list and len(copies)==len(owners) and {x[0] for x in copies}==owners,
                "reciprocal owner missing/extraneous")
        length,margin=model(node_xy[a],node_xy[b])
        minimum_margin=min(minimum_margin,margin)
        magnitudes[length]+=1
        ident=_source_identity([w,version,i,a,b,way_geometry,way_tags])
        state=set()
        seen_rd=set()
        physical_keys=[]
        for p,e,x,y in copies:
            key=(p,e)
            require(type(p) is type(e) is int and 0<=e<len(old.parcels[p].edges) and key not in s5_covered,
                    "bad or duplicated physical S5")
            op,np=old.parcels[p],new.parcels[p]
            old_wire,new_wire=op.edges[e],np.edges[e]
            require(tuple(tuple(z) for z in (x,y))==old_wire.ends and old_wire.length==1
                    and new_wire.length==length, "S5 endpoints or independently recomputed word mismatch")
            for side,((foreign,slot),(home,head),osm) in enumerate(zip(old_wire.ends,keys,endpoints,strict=True)):
                require(foreign==(p!=home), "incorrect S5 endpoint locality")
                if foreign:
                    require(op.foreign[slot]==node_xy[osm], "foreign S2 does not resolve original source coordinate")
                    foreign_used.add(node_xy[osm])
                else:
                    require(slot==head and op.heads[slot].get(e)==side, "local S4 endpoint or orientation changed")
            state.add((old_wire.flags & ~0x3000,old_wire.detail))
            seen_rd.add(op.names.get(e))
            s5_covered[key]=ident
            physical_keys.append(f"0x{((p<<12)|e):08x}")
            provenance.append([p,e,ident,length,SHORT if length<4 else EVIDENCE])
        require(len(state)==len(seen_rd)==1, "reciprocal copies differ in attributes or S7 relation")
        rd=next(iter(seen_rd))
        if rd is not None:
            named_logical+=1
            reciprocal_named+=len(copies)==2
        if ident==KOSMICHNA_ID:
            require(rd==KOSMICHNA_RD and physical_keys==[f"0x{(KOSMICHNA_KEY[0]<<12)|KOSMICHNA_KEY[1]:08x}"],
                    "Kosmichna key or RD drift")
            controls.append(dict(source_identity_sha256=ident,physical_keys=physical_keys,rd_ordinal=rd,length=length))
    require(all(len({p for p,_ in hs})==1 for hs in positions.values()) and
            all(len(positions[xy])==1 for xy in foreign_used),
            "foreign S2 target ambiguous or coincident group split")
    physical=sum(len(x.edges) for x in old.parcels)
    require(sum(len(p.names) for p in new.parcels)==sum(len(p.names) for p in old.parcels) and
            len(s5_covered)==physical and len(by_head)==sum(len(p.heads) for p in old.parcels),
            "physical S5/S4 or S7 omitted")
    actual_counts=dict(parcels=len(old.parcels),logical_s5=len(ids_seen),physical_s5=physical,
        source_heads=len(by_head),reciprocal_pairs=physical-len(ids_seen),
        physical_s7=sum(len(p.names) for p in old.parcels),logical_s7=named_logical,
        reciprocal_s7=reciprocal_named)
    require(actual_counts==expected, "wrong graph and address cardinalities")
    if exact_h26:
        require(len(controls)==1, "historical full-way Kosmichna identity not independently reproduced")
        require({rd for p in new.parcels for rd in p.names.values()}==set(range(rd_count)),
                "full original RD ordinal domain lost")
    provenance.sort()
    new_sha=sha(after)
    rebound=canon({"summary":dict(s,mp0_sha256=new_sha),"records":rows})+b"\n"
    largest_raw=max(p.extent[1] for p in new.parcels)
    report=dict(schema="map-factory-002-independent-s5-readback-v1",
        exact_h26_inputs=exact_h26, h26_commit=H26_COMMIT if exact_h26 else None,
        input_sha256=actual, output_mp0_sha256=new_sha, repeated_mp0_bytes_equal=True,
        no_change_outside_s5_length_in_decoded_payload=True, catalogue_order_bounds_and_aux_preserved=True,
        field_plus64_unchanged=True, plus90_preserved_as_zero=new.plus90==old.plus90==0,
        counts=actual_counts, straight_physical=physical, shaped_physical=0, closed_physical=0,
        exact_word_2_physical=sum(row[3]==2 for row in provenance),
        exact_word_3_physical=sum(row[3]==3 for row in provenance),
        logical_word_min=min(magnitudes),logical_word_max=max(magnitudes),
        logical_word_sum=sum(k*v for k,v in magnitudes.items()),
        minimum_distance_to_half_unit=str(minimum_margin), max_raw_parcel_bytes=largest_raw,
        max_packed_parcel_bytes=max(p.extent[2] for p in new.parcels),
        min_raw_headroom=MAX_RAW-largest_raw, overflows=0, graph_records_sha256=ids,
        rebound_crosswalk_sha256=sha(rebound), provenance_rows_sha256=sha(canon(provenance)),
        kosmichna=controls, model="independent decimal straight readback: rounded b, integral midpoint, half-up",
        unknown_native_acceptance=True, release="NO_GO", installable=False, drivable=False)
    return report,rebound,provenance


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("source","old_mp0","crosswalk","new_mp0","repeat_mp0"):
        p.add_argument(name,type=Path)
    a=p.parse_args(argv)
    try:
        require(not a.new_mp0.samefile(a.repeat_mp0), "repeat path must be a separate file, not an alias")
        report,_,_=audit(a.source.read_bytes(),a.old_mp0.read_bytes(),a.new_mp0.read_bytes(),
                         a.crosswalk.read_bytes(),a.repeat_mp0.read_bytes())
        print(pretty(report).decode("ascii"),end="")
    except (ValueError,KeyError,TypeError,IndexError,OSError,ET.ParseError) as exc:
        p.exit(2,f"BLOCKED: {exc}\n")


if __name__=="__main__":
    main()
