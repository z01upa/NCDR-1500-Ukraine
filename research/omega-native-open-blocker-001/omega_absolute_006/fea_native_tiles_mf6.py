"""Exact-source held FEA candidates with genuinely executed local stock leaves."""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys

from fea_tiles_mf6 import Grid, OEM_PITCH, SCALES, build, exact_delta_vertices, exact_reduce, need, pieces
from fea_verify_mf6 import verify

STAGE = "research/omega-native-open-blocker-001"
BASE = "8d6a884638d8426c2827a63d80ef1a1646106bfc"
OLD_FEA_PIN = "eecf41157a40f9e2d410ba57b5536fbf913c31feaa1f75dd2234fd52db9710f8"
MP0_PIN = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
SUBTYPE_MASKS = ((0,0),(1025,7),(1025,3),(1025,3))


def sha(b):
    return sha256(b).hexdigest()


def jsonbytes(v):
    return json.dumps(v, ensure_ascii=True, sort_keys=True, separators=(",",":")).encode("ascii")


def plans(parts, city, keys):
    xsplit = (parts[0][0][0] + parts[0][1][0]) // 2
    ysplit = (parts[0][0][1] + parts[0][1][1]) // 2
    x0,y0 = map(min,zip(*(p for row in parts for p in row)))
    X0,Y0 = map(max,zip(*(p for row in parts for p in row)))
    doc = {"grids":[],"keys":keys,"layers":[[]]}
    for dx,dy in OEM_PITCH:
        x = xsplit-dx * ((xsplit-x0)//dx+1)
        y = ysplit-dy * ((ysplit-y0)//dy+1)
        g=[x,y,dx,dy,(X0-x)//dx+2,(Y0-y)//dy+2]
        doc["grids"].append(g)
    for subtype,mask in SUBTYPE_MASKS[1:]:
        doc["layers"].append([dict(id=f"EDGE{n}",kind="line190",subtype=subtype,
                  mask=mask,parts=[list(path)]) for n,path in enumerate(parts)] + [
                    dict(id="LABEL",kind="label195",mask=1,label=city.upper()+" ", point=parts[0][0])])
    return doc


def check_scope(doc, groups):
    expected = Counter()
    labels = Counter()
    for l,g in enumerate(doc["grids"]):
        grid=Grid(*g)
        for r in doc["layers"][l]:
            if r["kind"]=="label195":
                xy=tuple(r["point"])
                labels[(l,grid.anchor_owner(xy),r["mask"],xy,r["label"].encode("ascii"))] +=1
                continue
            for p in r["parts"]:
                spans, _=pieces(grid,exact_reduce(tuple(map(tuple,p))))
                for c, path in spans:
                    expected[(l,c,r["mask"],r["subtype"],exact_delta_vertices(path))]+=1
    got = Counter()
    actual_labels = Counter()
    for row in groups:
        if row.kind==195:
            actual_labels[(row.level,row.cell,row.mask,*row.points)] +=1
        else:
            for p in row.points:
                got[(row.level,row.cell,row.mask,row.subtype,p)]+=1
    need(expected==got and labels==actual_labels,"candidate created/dropped source material or label")
    return dict(material_line_fragments=len(list(expected.elements())),point_labels=len(list(labels.elements())),
        no_cross_source_connection=True)


def exact_compiled_graph(graph, prepared):
    # Names/keys are independently bound by MF005 reader to the frozen MF002.
    # The held MF005 MP0 differs only in reviewed +64 header bytes.
    with prepared.open("rb") as f:
        from zipfile import ZipFile
        from author_fea_vectors_mf5 import PATHS, MP0_SHA
        with ZipFile(f) as z:
            baseline=z.read("H26-METRIC.NON_DRIVABLE/disabled/"+PATHS[0])
    need(sha(baseline)==MP0_SHA and sha(graph)==MP0_PIN and graph[94:]==baseline[94:],
         "unproven MP0 geometry binding")
    diff=[p for p,(a,b) in enumerate(zip(baseline,graph,strict=True)) if a!=b]
    need(diff==list(range(64,69)),"non-header MP0 change")
    return dict(mf005_mp0_sha256=MP0_PIN, mf002_mp0_sha256=MP0_SHA,
        unaffected_graph_bytes=len(graph)-94,changed_header_offsets=diff)


def stock_roundtrip(repo,modules,data,groups,spans,stock,shared):
    from atlas_fea_paths_mf5 import observe_original
    from atlas_fea_text_mf5 import label
    from cell_open import audit, stock_parser
    from map_open import as_reader
    from author_bitstream import unpack_zmember
    vm,m3,choose=stock
    new, out, stack=shared
    decoder = stock_parser(type(vm).__base__,
               (modules/"NavigationRem.dll/section_0.bin").read_bytes())
    rings = audit(as_reader(data),len(data),decoder)
    routes = choose(m3,vm,data)
    need(routes["mapping_count"]==39 and routes["graph_lane_eligible_count"]==12 and
         routes["descriptor_flags32"]==[0,190,190,190],"original-shaped lane distribution")
    gate = m3.header_gate(vm,data[:92])
    need(gate["decision"]=="MAGIC_MISMATCH","held signature must remain disabled")
    all_rows = []
    for row in groups:
        bit=row.mask & -row.mask
        if row.kind==190:
            evidence=observe_original(vm,row.raw,bit)
            need([x["count"] for x in evidence["stock_run_slices"]]==[len(p) for p in row.points],
                 "native wrapper slice chose a different stroke")
            all_rows.append(dict(kind=190,level=row.level,cell=row.cell,index=row.index,**evidence))
        else:
            _, trimmed, x=label(vm,row.raw,bit)
            need(trimmed==row.points[1].rstrip(b" "),"label trim differs")
            all_rows.append(dict(kind=195,level=row.level,cell=row.cell,index=row.index,**x))
    # Same bytes selected from the just-written physical cell, not synthesized
    # for the stock compressed reader. The outer wrapper/FILE remain unproven.
    zproof=[]
    for level in (1,2,3):
        a_case=next((x for x in spans if x[0]==level and 0<x[3]-x[2]<x[4]),None)
        need(a_case is not None,"missing actual compressed writer cell")
        _,i,a,b,n,records=a_case
        actual=unpack_zmember(new,out,stack,data[a:b],n)
        zproof.append(dict(level=level,cell=i,physical_offset=a,record_count=records,**actual))
    return dict(scale_and_graph_branch=routes, expected_held_header_refusal=gate,
        native_cell_rows=rings, direct_native_record_ops=all_rows, direct_native_inflate=zproof,
        no_stock_wrapper_completed=True, provider_opened=False, actual_pixels=False)


def run(repo,modules,archive,reference,graph,output):
    root=repo/STAGE
    sys.path[:0]=[str(root/n) for n in ("omega_absolute_005","h22_process","h21_process")] 
    from atlas_fea_paths_mf5 import load
    from author_fea_vectors_mf5 import prepare
    m3, choose, *_=load(repo)
    vm,_=m3.runtime(repo,modules)
    # Reuse the exact pinned MF003 NavigationRem/COREDLL runtime mapping.
    # Direct decode inputs are data buffers, never service/API substitutes.
    # For these pure leaves every original mapped byte is read-only.
    mapped=tuple((at,at+size) for _,_,at,size,_ in m3.SIZES)
    class GuardedStockInflate(type(vm)):
        def put(self, at, data):
            need(not any(at<b and a<at+len(data) for a,b in mapped),
                 "mapped original ROM is read-only during decode")
            super().put(at,data)
    def fresh():
        result=GuardedStockInflate(vm.rom)
        result.base=m3.NAV
        return result
    decomp=(fresh,m3.OUT,m3.STACK)
    binding = exact_compiled_graph(graph.read_bytes(),archive)
    baseline=reference.read_bytes()
    need(sha(baseline)==OLD_FEA_PIN,"wrong held-scale baseline")
    keys=[list(struct.unpack_from(f">{n}I",baseline,100+76*i+40)) for i,n in enumerate(SCALES)]
    frozen_routes=choose(m3,vm,baseline)
    need(frozen_routes["mapping_count"]==39 and frozen_routes["graph_lane_eligible_count"]==39,
         "frozen held 005 baseline differs")
    receipts={}
    for city, physical, rds, paths, _, __ in prepare(repo,archive):
        doc=plans(paths,city,keys)
        blob, stats=build(repo,doc)
        alternate=deepcopy(doc)
        for a in alternate["layers"]:
            a.reverse()
        reverse, stats_reverse=build(repo,alternate)
        need((blob,stats)==(reverse,stats_reverse),"permutation nondeterminism")
        independent,spans,scan=verify(blob)
        source=check_scope(doc,independent)
        controls=stock_roundtrip(repo,modules,blob,independent,spans,(vm,m3,choose),decomp)
        if output:
            with (output/(city+".NON_DRIVABLE.fealab")).open("xb") as f:
                f.write(blob)
        # Negative control cleanly changes one *lab* key. A real selector
        # decline in 3 profiles cannot be made a success in readiness later.
        bad=bytearray(blob)
        struct.pack_into(">I",bad,140,49_999_999)
        selection=m3.select(vm,bad)
        need(selection["valid_assignments"]==36 and all(row[0] is None for row in selection["as_levels"]),
             "frozen selector missed a deliberately wrong author key")
        receipts[city]=dict(source_mf002_physical_keys=list(physical),source_RDs=rds,
            source_plan_sha256=sha(jsonbytes(doc)),writer=stats, independent_readback=scan,
            source_comparison=source,readback_and_reordered_build=True,stock=controls,
            bad_scale_controls_passed=3,scope="isolated non-geographic style/LOD attribution; not independently authored map features")
    need(len(receipts)==2,"both city domains required")
    return dict(schema="mf6-candidate-fea-closed-cell-native-leaves-v1",
        base_commit=BASE, regression_MF005_sha256=OLD_FEA_PIN, graph_binding=binding,
        stock_scale_regression=frozen_routes,held_author_profile=receipts,
        system_replies_substituted=False,siemens_code_modified=False, native_atlas_frame=False,
        native_full_fea_open=False, live_provider=False, iso_created=False, release="BLOCKER 001 / NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("repo","modules","archive","reference","graph"):
        p.add_argument("--"+arg,type=Path,required=True)
    p.add_argument("--output",type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True))


if __name__=="__main__":
    main()
