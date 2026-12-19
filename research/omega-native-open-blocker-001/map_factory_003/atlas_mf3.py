"""Provenance-pinned MF003 FEA diagnostics and detached scale-key-only compiler."""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import sys
import zlib

BASE = "b24d1acd7240f3dbebb9877ef315a343fb6bf12f"
FEA_SHA = "941b99c321d788caa78709790bb93cd1deef668b7cf322aec6d77648d072940d"
MP0_SHA = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
CROSS_SHA = "463a8f2d7713c3dcc02d99b97ab08c22c78786b79e3f979029498ded5556cee7"
READER_SHA = "af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d"
IMAGE_SHA = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
PINS = {"FEA": FEA_SHA, "MP0": MP0_SHA, "rebound_crosswalk": CROSS_SHA, "ROM": IMAGE_SHA}
OUT_NAME = "MF003-SCALE-KEYS-ONLY.NON_DRIVABLE.fealab"
LAYOUT = (4, 3, 2, 4)
KEY_OFFSETS = tuple(100 + 76*l + 40 + 4*i for l, count in enumerate(LAYOUT) for i in range(count))
ROW = struct.Struct(">IIH")
DESCRIPTOR = struct.Struct(">19i")
RECORD = struct.Struct(">BBHiiiBBiihh")


def need(condition, text):
    if not condition:
        raise ValueError(text)


def digest(blob):
    return sha256(blob).hexdigest()


def pinned(path, pin):
    data = path.read_bytes()
    need(digest(data) == pin, f"wrong frozen input {path.name}")
    return data


def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


def project_keys(image):
    need(digest(image) == IMAGE_SHA, "wrong addressed Siemens ROM")
    physical = 0x8ccd7000 - 0x8c1f0000
    tables = tuple(tuple(struct.unpack_from("<I", image, physical+va-0x10b4000+28*i)[0]
                         for i in range(13)) for va in (0x10bfea0, 0x10c000c, 0x10c0178))
    need(tables[0] == tables[1] == tables[2], "stock scale profiles disagree")
    need(len(set(tables[0])) == 13 and all(k > 1300 and k % 100 == 0 for k in tables[0]),
         "stock scale keys outside reviewed integer domain")
    return tuple(k//100 for k in tables[0])


def slots(data):
    return tuple(struct.unpack_from(">I", data, o)[0] for o in KEY_OFFSETS)


def verify_overlay(old, revised, keys):
    need(len(old) == len(revised), "scale overlay changed file size")
    need(old[:100] == revised[:100] and not any(revised[:88]), "scale overlay touched disabled header")
    need(slots(old) == tuple(range(1, 14)) and slots(revised) == tuple(keys), "wrong key table")
    diff = [i for i, (a,b) in enumerate(zip(old, revised, strict=True)) if a != b]
    allowed = {i for o in KEY_OFFSETS for i in range(o, o+4)}
    need(bool(diff) and set(diff) <= allowed, "outside-scale mutation")
    return diff


def compile_overlay(fea, image):
    need(digest(fea) == FEA_SHA, "wrong MF002 FEA; refuse to rebind mixed revision")
    need(fea[:88] == bytes(88) and struct.unpack_from(">I", fea, 88)[0] == 4 and
         tuple(struct.unpack_from(">I", fea, 100+76*l+36)[0] for l in range(4)) == LAYOUT and
         slots(fea) == tuple(range(1,14)), "not the retained ordinal-only disabled FEA")
    keys = project_keys(image)
    out = bytearray(fea)
    for off, scale in zip(KEY_OFFSETS, keys, strict=True):
        struct.pack_into(">I", out, off, scale)
    result = bytes(out)
    return result, verify_overlay(fea, result, keys)


@dataclass(frozen=True)
class Feat:
    layer: int
    owner: int
    ordinal: int
    shape: tuple
    raw: bytes

    @property
    def unordered(self):
        return tuple(sorted(self.shape))


def exact_payload(data, count):
    need(0 < len(data) <= count <= 1_000_000, "invalid FEA cell extent")
    if len(data) == count:
        return data
    d = zlib.decompressobj()
    out = d.decompress(data, count+1)
    need(len(out) == count and d.eof and not d.unused_data and not d.unconsumed_tail, "zlib extent")
    return out


def levels(data):
    """Independent sequential readback for this authored type20-only profile."""
    need(len(data) >= 404 and struct.unpack_from(">I", data, 88)[0] == 4, "wrong FEA shape")
    max_logical = max_stored = 0
    expected_dir = 404
    for l in range(4):
        d = DESCRIPTOR.unpack_from(data, 100+76*l)
        x,y,X,Y,dx,dy,nx,ny,gate,arity,*_ = d
        need(arity == LAYOUT[l] and min(dx,dy,nx,ny)>0 and nx*ny <= 500_000, "bad FEA grid")
        need(x<X and y<Y and (X-x)//dx == nx-1 and (Y-y)//dy == ny-1, "bad FEA grid extent")
        off = d[-1]
        tail = off+ROW.size*(nx*ny+1)
        need(expected_dir == off < tail <= len(data), "noncontiguous FEA directory")
        table = tuple(ROW.iter_unpack(data[off:tail]))
        need(table[0][0] == tail and table[-1][1:] == (0,0), "bad FEA directory sentinel")

        def cell(px, py):
            need(x<=px<=X and y<=py<=Y, "geometry outside declared FEA")
            return ((py-y)//dy)*nx + (px-x)//dx

        records = []
        counts = Counter()
        hop = set()
        for i, ((a,n,k),(b,_,_)) in enumerate(zip(table,table[1:])):
            need(tail<=a<=b<=len(data), "non-monotone FEA cell physical extent")
            if a == b:
                need(n == k == 0, "zero stored bytes in the nonempty FEA cell")
                counts["empty"] += 1
                continue
            need(k>0 and n == RECORD.size*k, "bad authored FEA record span")
            q = exact_payload(data[a:b], n)
            max_logical = max(max_logical,n)
            max_stored = max(max_stored,b-a)
            counts["nonequal_zlib" if b-a!=n else "raw"] += 1
            for j,t in enumerate(RECORD.iter_unpack(q)):
                kind,flags,sub,points,xlabel,ylabel,mask,label,sx,sy,rx,ry=t
                need((kind,flags,sub,points,mask,label)==(20,0,0,2,1,0)
                     and (sx,sy)==(xlabel,ylabel), "unexpected authored FEA layout")
                end=(sx+rx,sy+ry)
                need(cell(sx,sy)==i, "FEA start point not in stored owner cell")
                other=cell(*end)
                counts["end_in_another_cell"]+=int(other!=i)
                hop.add((abs(i%nx-other%nx),abs(i//nx-other//nx)))
                start=j*RECORD.size
                records.append(Feat(l,i,j,((sx,sy),end),q[start:start+RECORD.size]))
        expected_dir = table[-1][0]
        counts["records"]=len(records)
        counts["maximum_cell_index_gap"]=max(max(v) for v in hop)
        yield d, records, dict(counts)
    need(expected_dir==len(data) and struct.unpack_from(">II",data,92)==(max_logical,max_stored),
         "wrong FEA EOF or declared maxima")


def get_reader(repo):
    path=repo/"research/omega-native-open-blocker-001/map_factory_002/h26_metric_readback.py"
    pinned(path,READER_SHA)
    spec=spec_from_file_location("mf3_pinned_mf002_reader",path)
    mod=module_from_spec(spec)
    sys.modules[spec.name]=mod
    spec.loader.exec_module(mod)
    return mod


def graph_shapes(mp0, private, repo):
    need(digest(mp0)==MP0_SHA and digest(private)==CROSS_SHA, "mixed MP0 or final crosswalk")
    reader=get_reader(repo)
    graph=reader.parse_mp0(mp0,2976)
    cw=reader.strict_json(private)
    need(cw["summary"]["mp0_sha256"]==MP0_SHA, "crosswalk references another MP0")
    tally=Counter(); used=set(); by_key={}
    for _way,_ix,_u,_v,_west,_head0,_head1,physical in cw["records"]:
        need(len(physical) in (1,2), "unexpected source occurrence copies")
        images=[]
        for pn,i,left,right in physical:
            p=graph.parcels[pn]
            key=(pn,i)
            need(key not in used and (tuple(left),tuple(right))==p.edges[i].ends,"crosswalk S5 drift")
            used.add(key)
            points=tuple((p.foreign if ext else p.positions)[ref] for ext,ref in p.edges[i].ends)
            geom=tuple(sorted(points))
            images.append(geom)
            by_key[key]=geom
        need(len(set(images))==1, "reciprocal geometry differs")
        tally[images[0]]+=1
    need(len(used)==116090 and len(used)==sum(len(p.edges) for p in graph.parcels) and
         tally.total()==114653, "incomplete MF002 FEA to graph control")
    return tally,by_key


def analyze(fea, overlay, mp0, crosswalk, repo):
    need(digest(fea)==FEA_SHA, "not frozen FEA input")
    old_shapes, graph_key=graph_shapes(mp0,crosswalk,repo)
    original_levels=list(levels(fea))
    overlay_levels=list(levels(overlay))
    previous=old_shapes
    controls={}
    summary=[]
    for (d,rows,count),(a,r,c) in zip(original_levels,overlay_levels,strict=True):
        l=rows[0].layer
        need(rows==r and count==c and d[:9]==a[:9] and d[-1]==a[-1],
             "native scale key patch changed unrelated cells or descriptors")
        keys = Counter(x.unordered for x in rows)
        need(not keys-previous and (l>0 or keys==old_shapes),"authored FEA shapes no longer agree with selected graph")
        summary.append(dict(count,
                            bounds=list(d[:4]), grid=list(d[6:8]), pitch=list(d[4:6]),
                            processing_gate_32=d[8], distinct_coordinate_pairs=len(keys),
                            parent_level_exact_subset=True, total_in_previous_level=previous.total(),
                            road_generalization_established=False,
                            synthetic_type20_mask1_count=len(rows)))
        previous=keys
        if l==0:
            cosm=[x for x in rows if x.unordered==graph_key[(80,24)]]
            need(len(cosm)==1,"ambiguous Kosmichna geometry raster witness")
            controls["kosmichna"]=dict(layer=0, cell=cosm[0].owner, row=cosm[0].ordinal,
                                       raw_record_sha256=digest(cosm[0].raw),
                                       physical_s5_key="0x00050018",
                                       equality_scope="unordered_coordinate_pair_not_semantic_type")
    return dict(levels=summary, controls=controls, all_L0_multiset_exact=True,
                exact_logical_s5=old_shapes.total(), exact_physical_s5=len(graph_key),
                native_frame=False, native_provider=False)


def main():
    p=ArgumentParser(description=__doc__)
    for name in ("repo","fea","mp0","crosswalk","addressed-rom"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--output-directory",type=Path,help="optional fresh-existing folder for a detached disabled FEA")
    a=p.parse_args()
    f=pinned(a.fea,FEA_SHA); m=pinned(a.mp0,MP0_SHA)
    c=pinned(a.crosswalk,CROSS_SHA); image=pinned(a.addressed_rom,IMAGE_SHA)
    overlay,changed=compile_overlay(f,image)
    proof=analyze(f,overlay,m,c,a.repo)
    if a.output_directory is not None:
        with (a.output_directory/OUT_NAME).open("xb") as h:
            h.write(overlay)
    print(json.dumps(dict(base=BASE,input_sha256=PINS,
                          output=dict(file=OUT_NAME,sha256=digest(overlay),bytes=len(overlay),
                                      exact_changed_byte_offsets=changed, old_keys=slots(f),
                                      disabled_scale_keys=slots(overlay)),
                          release="NO_GO",installable=False,regional_identity_written=False,
                          enabled_resource=False, observations=proof),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
