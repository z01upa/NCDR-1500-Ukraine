"""Exercise tiling at full MF005 graph scale; no OEM style/LOD claim or release."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from zipfile import ZipFile

from fea_tiles_mf6 import OEM_PITCH, SCALES, CellCapacity, build, need
from fea_verify_mf6 import verify
from fea_native_tiles_mf6 import OLD_FEA_PIN, exact_compiled_graph, STAGE, SUBTYPE_MASKS

ZIP_PIN="65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
CW_PIN="463a8f2d7713c3dcc02d99b97ab08c22c78786b79e3f979029498ded5556cee7"
READER_PIN="af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d"


def digest(b):
    return sha256(b).hexdigest()


def run(repo,archive,graph,reference):
    stages=repo/STAGE
    sys.path[:0]=[str(stages/x) for x in ("map_factory_002","omega_absolute_005","map_factory_003")]
    from h26_metric_readback import parse_mp0,strict_json
    need(digest((stages/"map_factory_002/h26_metric_readback.py").read_bytes())==READER_PIN,
         "wrong independent MP0 reader")
    need(digest(archive.read_bytes())==ZIP_PIN,"wrong archive")
    m=graph.read_bytes()
    binding=exact_compiled_graph(m,archive)
    from author_fea_vectors_mf5 import PATHS,MP0_SHA
    with ZipFile(archive) as z:
        predecessor = z.read("H26-METRIC.NON_DRIVABLE/disabled/" + PATHS[0])
        cw=z.read("H26-METRIC.NON_DRIVABLE/private/FINAL-CROSSWALK.private.json")
    need(digest(cw)==CW_PIN,"wrong re-bound source-crosswalk bytes")
    need(digest(predecessor)==MP0_SHA and predecessor[94:]==m[94:], "different graph body")
    pkg=parse_mp0(predecessor,2976)
    source=strict_json(cw)
    need(len(source["records"])==114653,"logical source interval counts")
    used=set(); paths=[]
    for way,occ,_,__,___,____,_____,physical in source["records"]:
        need(len(physical) in (1,2),"reciprocal multiplicity")
        fragments=[]
        for p,j,start,end in physical:
            parcel=pkg.parcels[p]
            ed=parcel.edges[j]
            key=(p,j)
            need(key not in used and (tuple(start),tuple(end))==ed.ends and not ed.flags&0x8000,
                 "unresolved graph source or curved baseline")
            used.add(key)
            points=tuple((parcel.foreign if ext else parcel.positions)[i] for ext,i in ed.ends)
            fragments.append(tuple(sorted(points)))
        need(len(set(fragments))==1,"reciprocal display geometry differs")
        need(fragments[0][0]!=fragments[0][1],"collapsed source graph geometry")
        paths.append((f"{way}:{occ}",[fragments[0]]))
    need(len(used)==116090 and len(paths)==114653,"failed full source/physical count")
    prototype=reference.read_bytes()
    need(digest(prototype)==OLD_FEA_PIN,"wrong audited scale source")
    west=min(g[0][0][0] for _,g in paths);south=min(p[1] for _,g in paths for p in g[0])
    east=max(g[0][1][0] for _,g in paths);north=max(p[1] for _,g in paths for p in g[0])
    # Place the deliberate synthetic compiler boundary inside the region using
    # genuine original pitches, not using an assumed emulated viewport.
    grids=[[west-3,south-3,dx,dy,1+(east-west+3)//dx,1+(north-south+3)//dy]
           for dx,dy in OEM_PITCH]
    doc=dict(grids=grids,
        keys=[list(struct.unpack_from(f">{n}I",prototype,100+76*l+40)) for l,n in enumerate(SCALES)],
        layers=[[]]+[[dict(id=k,kind="line190",subtype=subtype,mask=mask,parts=p)
                      for k,p in paths] for subtype, mask in SUBTYPE_MASKS[1:]])
    trials=[]
    for _ in range(7):
        try:
            result,stats=build(repo,doc)
            break
        except CellCapacity as e:
            row=doc["grids"][e.level]
            x,y,dx,dy,_,__=row
            tx=max(2,min(dx//2,(east-x+1)//3))
            ty=max(2,min(dy//2,(north-y+1)//3))
            need((tx,ty)!=(dx,dy),"held minimum pitch still exceeds readback bound")
            trials.append(dict(level=e.level, cell=e.cell, logical=e.logical, records=e.records,
                refused_pitch=[dx,dy], next_held_pitch=[tx,ty]))
            doc["grids"][e.level]=[x,y,tx,ty,1+(east-x)//tx,1+(north-y)//ty]
    else:
        raise ValueError("held adaptive pitch budget exhausted")
    need(bool(trials),"expected oversized original-pitch negative did not reproduce")
    rows,spans,independent=verify(result)
    physical_s7=sum(len(p.names) for p in pkg.parcels)
    need(physical_s7==44204,"S7 regression")
    need(all(independent["totals"][l]["line_runs"]==stats["levels"][l]["material_fragments"]
             for l in (1,2,3)),"full stress pen-up/ownership readback differs")
    return dict(schema="mf006-full-mp0-fea-tiling-throughput-control-v1",bind=binding,
        crosswalk_sha256=CW_PIN,archive_sha256=ZIP_PIN, frozen_fea_reference_sha256=OLD_FEA_PIN,
        logical_sources=len(paths),physical_edges=len(used),unchanged_physical_s7=physical_s7,
        all_three_coarse_levels_receiving_same_synthetic_display_style=True,
        positive=stats,independent_readback=independent,spans_checked=len(spans),wire_records_checked=len(rows),
        native_io=False,route=False,actual_frame=False,published_map=False,
        output_written=False,road_selection_or_visual_lod_policy_established=False,
        original_pitch_negative_and_adaptive_retries=trials,
        final_pitch=[x[2:4] for x in doc["grids"]],coarse_lab_pitch_not_promoted=True,
        corpus_policy="uniform display-style stress only; no new route, coverage or OEM style assumption",
        release="BLOCKER 001 / NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("repo","archive","graph","reference"):
        p.add_argument("--"+arg,type=Path,required=True)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True))


if __name__=="__main__":
    main()
