"""Independent orig-H25 capacity and H26 stale/rehashed-input controls; never writes MP0."""
import argparse
import json
from pathlib import Path
import sys

from mp0_s7_container import (CapacityError, H23_MP0, H25_S7, H26_SCHEMA, ROOT, S7, canonical,
                             digest, read_independently, repack, strict_json)
for stage in ("h25_process","h23_process","h22_process","h21_process"):
    sys.path.insert(0,str(ROOT/stage))
from author_s7 import s7_manifest
from typed_reissue import Graph


def run(g, h23, rd, fresh_typed, baseline_typed, fresh_s7, reader):
    geom, old_geom, logical = g.read_bytes(), h23.read_bytes(), rd.read_bytes()
    tf, to, ds = fresh_typed.read_bytes(), baseline_typed.read_bytes(), fresh_s7.read_bytes()
    read = read_independently(reader)
    h25 = canonical(s7_manifest(Graph.load(h23,reader,H23_MP0),logical,strict_json(to)))+b"\n"
    try:
        repack(old_geom,logical,to,h25,read,pins={"geometry":H23_MP0,"s7":H25_S7})
    except CapacityError as e:
        width = e.rows
    else:
        raise ValueError("H25 historical full S7 unexpectedly produced an MP0")
    if width != [{"parcel":5,"required_logical_bytes":66718,"S7_rows":826},
                 {"parcel":65,"required_logical_bytes":74446,"S7_rows":1494}]:
        raise ValueError("historical capacity controls unexpectedly shifted")
    real = strict_json(ds)
    if real["schema"] != H26_SCHEMA:
        raise ValueError("H26 fresh input is required")
    def check(name, geometry, typed, detached, msg):
        raw = detached if type(detached) is bytes else canonical(detached)+b"\n"
        try:
            repack(geometry,logical,typed,raw,read,
                   pins={"geometry":digest(geometry),"s7":digest(raw)},baseline_typed=to)
        except ValueError as e:
            if msg not in str(e):
                raise ValueError(f"{name} failed at unexpected guard: {e}") from e
            return name
        raise ValueError(f"{name} incorrectly admitted")
    rejections = [check("stale_H23_mp0_with_fresh_H26",old_geom,tf,ds,"S7 manifest release, pins, or policy"),
                  check("stale_typed_H23_with_fresh_H26",geom,to,ds,"wrong geometry typed manifest pin"),
                  check("stale_H25_rows_with_fresh_H26",geom,tf,h25,"S7 manifest release, pins, or policy")]
    stale = strict_json(ds)
    m = stale["parcels"][0]
    data = bytes.fromhex(m["wire_hex"])
    e,t,ord0 = S7.unpack_from(data)
    changed = S7.pack(e,t,(ord0+1)%2976)+data[7:]
    m["wire_hex"],m["wire_sha256"] = changed.hex(),digest(changed)
    rejections.append(check("rehashed_S7_wrong_owner",geom,tf,stale,
                            "S7 bytes or counts disagree with independent typed expansion"))
    stale = strict_json(ds)
    wrong = strict_json(tf)
    reference = strict_json(to)
    k = next(k for k,v in reference["records"].items() if len(v[2])==2)
    _, rdnum, refs = wrong["records"][k]
    _, p, e = refs.pop()
    stale["typed_manifest_sha256"] = digest(canonical(wrong))
    q = next(q for q in stale["parcels"] if q["parcel"] == p)
    prior = bytes.fromhex(q["wire_hex"])
    target = S7.pack(e,0,rdnum)
    rows = [prior[i:i+7] for i in range(0,len(prior),7)]
    if rows.count(target)!=1:
        raise ValueError("chosen reciprocal's physical row was absent from fresh H26")
    rows.remove(target)
    q["rows"] -=1
    if q["rows"]:
        b = b"".join(rows)
        q["wire_hex"],q["wire_sha256"] = b.hex(),digest(b)
    else:
        stale["parcels"].remove(q)
    stale["physical_rows"] -=1
    stale["multi_copy_occurrences"] -=int(len(refs)==1)
    rejections.append(check("rehashed_both_manifests_lost_reciprocal",geom,canonical(wrong)+b"\n",stale,
                            "stale RD owner or lost physical copy"))
    return {"old_H25_exact_s7_manifest_sha256":H25_S7,"old_H25_full_insert_refused_before_output":width,
            "mixed_or_tampered_inputs_refused":rejections,"media_emitted":False,"release":"NO_GO"}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for v in ("geometry","h23_geometry","rd_logical","fresh_typed","baseline_typed","fresh_s7","reader"):
        p.add_argument(v,type=Path)
    a=p.parse_args()
    print(json.dumps(run(*vars(a).values()),sort_keys=True,indent=2))
