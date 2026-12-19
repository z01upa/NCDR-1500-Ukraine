"""Qualify detached S10 geometry carriers from original OSM occurrences bound to MF005."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import closing
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from road_ir_readback_mf6 import EXACT_XML, MF5, ROOT, check, dj, file_sha, mp0_reader
from road_ir_mf6 import query_db, wire

SCHEMA="omega006-s10-geographic-author-carrier-v1"
# Windows for differential tests, not claims about municipality boundaries.
WINDOWS={
    "kharkiv_sample":[361600000,499250000,363900000,500750000],
    "pisochyn_sample":[360600000,499100000,361500000,499850000],
}
OLD_HELPERS={
    "omega_absolute_005/s10_native_shape_controls.py":'adaccb41de0b9f13ea67ac52acaf4fb557e67dca87529eb0f4a9224b6a4929dc',
    "omega_absolute_005/s10_shape_factory.py":'1fcf5fafafdbd45b341ed2b9670da7873184d85a5e76af1d936d1545eadb8519',
    "one_road/s4_field_291.py":"9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
    "map_factory_002/native_author_metric.py":"810695711feb098aaaab3777902b2d27136c5b6a8837dfc1267ae6a40f17d21f",
    "map_factory_001/s5_common.py":"5f91f1852e1cf702f8b2ce3e6cba3a9d6f75c76c280ef1b82844f6b0b201682e",
    "map_factory_001/s5_stock_distance.py":"b3aad2d9b7870bc2b6e6a6545bd184a80d25ef6f8e6b26dc54ac9b99ca7809a4",
    "map_factory_001/native_s5_consumers.py":"15e0722365b6783561efdda699fa3ba565c5e7e9523c82b1f06150394997ba66",
    "genesis_001/physical_witness.py":"63174e10b182ef332abff5437722f5fb9e59f57ba7fdbe06171da08130abe3c5",
}


def sh(raw):
    return sha256(raw).hexdigest()


def helpers(repo,modules):
    base=repo/ROOT
    for rel,pin in OLD_HELPERS.items():
        check(file_sha(base/rel)==pin, "unknown pinned native replay component: "+rel)
    import pypcode
    check(pypcode.__version__=="3.3.3","PyPcode 3.3.3 required")
    sys.path[:0]=[str(base/k) for k in ("omega_absolute_005","map_factory_002","map_factory_001")]
    from native_author_metric import Native, xy_reference
    from s10_native_shape_controls import carrier, stock_select, lines
    eng=Native(modules,base/"one_road/s4_field_291.py",base/"map_factory_001")
    return eng, carrier, stock_select, lines, xy_reference


def inside(raw,window):
    return all(window[0]<=x<=window[2] and window[1]<=y<=window[3] for x,y in raw)


def turn_area(path):
    (a,b,c)=path
    return (b[0]-a[0])*(c[1]-b[1])-(b[1]-a[1])*(c[0]-b[0])


def exact_inputs(repo, candidate, archive):
    r=mp0_reader(repo)
    raw, _ = r.regular(candidate,r.SIZE)
    check(r.digest(raw)==MF5==r.CANDIDATE, "exact MF005 MP0 input required")
    parcels=r.parse_wire(raw)[0]
    m,_,xraw,_,_,_=r.archive_inputs(archive)
    check(m["exact_source_sha256"]==EXACT_XML,"wrong author source lineage")
    cross=r.json_strict(xraw)["records"]
    check(r.digest(r.canon(cross))==r.RECORDS,"invalid crosswalk order/content")
    return parcels, {(a[0],a[1]):a for a in cross},r.digest(xraw)


def choose(db, parcels, mapping, windows, q13, limit):
    counts={k:Counter() for k in windows}
    positive={k:[] for k in windows}
    seen={k:set() for k in windows}
    mids={k:set() for k in windows}
    all_degree=Counter()
    for a,b in db.execute("SELECT a,b FROM e"):
        all_degree.update((a,b))
    via_nodes={n for n, in db.execute("SELECT ref FROM member WHERE kind='node' AND role='via'")}
    tagged_ways={w for w, in db.execute("SELECT ref FROM member WHERE kind='way'")}
    for w,i,a,b,c,x0,y0,x1,y1,x2,y2,status in db.execute("""
        SELECT aa.w,aa.i,aa.a,aa.b,bb.b,a.x,a.y,b.x,b.y,c.x,c.y,b.control
        FROM e aa JOIN e bb ON aa.w=bb.w AND aa.i+1=bb.i AND aa.b=bb.a
        JOIN n a ON a.id=aa.a JOIN n b ON b.id=aa.b JOIN n c ON c.id=bb.b
        WHERE aa.geometry='two_typed_endpoints' AND bb.geometry='two_typed_endpoints'
        ORDER BY aa.w,aa.i"""):
        src=((x0,y0),(x1,y1),(x2,y2))
        window_names=[k for k,bbox in windows.items() if inside(src,bbox)]
        if not window_names:
            continue
        for name in window_names:
            out=counts[name]
            out["consecutive_pairs_in_window"]+=1
            if status or all_degree[b]!=2 or b in via_nodes or w in tagged_ways or a==c:
                out["junction_control_or_relation_held"]+=1
                continue
            k1,k2=(w,i),(w,i+1)
            row1,row2=mapping[k1],mapping[k2]
            check(row1[2:4]==[a,b] and row2[2:4]==[b,c],
                  "wrong ordered OSM occurrence in paired geometry")
            copies=[row1[-1],row2[-1]]
            if any(len(x)!=1 for x in copies) or copies[0][0][0]!=copies[1][0][0]:
                out["interparcel_or_mixed_owner_held"]+=1
                continue
            p,j=copies[0][0][:2]
            q,k=copies[1][0][:2]
            ori=((p,j),(q,k))
            e1,e2=parcels[p].edge[j],parcels[q].edge[k]
            f1,op1,ends1,stored1=e1
            f2,op2,ends2,stored2=e2
            check(not (f1|f2)&0x3000,"two local bindings disagreed with locality flags")
            after1=parcels[p].street.get(j)
            if after1!=parcels[q].street.get(k) or f1!=f2 or op1!=op2:
                out["rd_or_detail_disagreement_held"]+=1
                continue
            path=tuple(tuple(map(wire,pt)) for pt in src)
            from_wire=tuple(parcels[p].position[z] for _,z in ends1)
            into_wire=tuple(parcels[q].position[z] for _,z in ends2)
            check(from_wire[::1 if row1[4] else -1]==path[:2] and
                  into_wire[::1 if row2[4] else -1]==path[1:], "wrong original order or coordinate immutability")
            if len(set(path))!=3 or not turn_area(path):
                out["zero_area_or_repeated_vertex_held"]+=1
                continue
            dx,dy=path[1][0]-path[0][0],path[1][1]-path[0][1]
            # Object will also be replayed in reverse for cuts; installable author
            # evidence deliberately remains restricted to signed deltas on either side.
            du,dv=path[2][0]-path[1][0],path[2][1]-path[1][1]
            if any(abs(v)>32767 for v in (dx,dy,du,dv)):
                out["signed_delta_bounds_held"]+=1
                continue
            words=(q13(path[0],path[1]),q13(path[1],path[2]))
            if words!=(stored1,stored2) or min(words)<4:
                out["native_chord_words_differ_or_short_held"]+=1
                continue
            out["strictly_admissible_detached_carrier_pairs"]+=1
            if len(positive[name])<limit and not (set(ori)&seen[name]) and not (set(path)&mids[name]):
                seen[name].update(ori)
                mids[name].update(path)
                positive[name].append((path,words,ori,b))
    check(all(len(items)==limit for items in positive.values()),"insufficient independent qualified carrier pairs")
    return counts,positive


def run(repo, modules, ir, candidate, archive, output=None, samples=12):
    check(type(samples) is int and 1<=samples<=24, "bounded per-window carrier sample")
    eng,carrier,pick,lines,xy=helpers(repo,modules)
    q13 = lambda a,b:eng.model(a,b,eng.cos_table)
    receipts=json.loads((ir/"ROAD-IR-RECEIPT.json").read_text())
    dbpath=ir/"ROAD-IR.NON_DRIVABLE.sqlite"
    check(file_sha(dbpath)==receipts["local_db_sha256"] and
          receipts["source"]["osm_sha256"]==EXACT_XML and
          receipts["source"]["window_e7"] is None and receipts["release"]=="NO_GO",
          "real author carrier requires exact full source without window cropping")
    parcels,mapping,cross_sha=exact_inputs(repo,candidate,archive)
    with closing(query_db(dbpath)) as db:
        counts,groups=choose(db,parcels,mapping,WINDOWS,q13,samples)
    payloads={}
    out={}
    for name,g in sorted(groups.items()):
        page,sums,section=carrier(q13,tuple(row[0] for row in g))
        norm=eng.norm(page)
        rows=[]
        for e,(path,dists,physical,node) in enumerate(g):
            total=sums[e]
            check(total==sum(dists) and total>=8, "exact frozen chord sum not preserved")
            line, shape_steps=eng.stock_vertices(norm,e,3)
            check(lines(line)==path and struct.unpack_from("<I",norm[2],16*e+12)[0]==total,
                  "original native normalizer/shape expansion differs on actual source geometry")
            native_lengths=tuple(eng.chord(line[12*j:12*j+24],path[j:j+2]) for j in (0,1))
            check(native_lengths==dists, "native metric leaf changed one of the held physical S5 words")
            checks=[]
            for reverse in (False,True):
                middle_path_offset=dists[1 if reverse else 0]
                for offset in sorted({0,total,middle_path_offset-1,middle_path_offset,middle_path_offset+1}):
                    walk,chord,prior,cur,steps=pick(eng,line,dists,offset,reverse)
                    pt=lines(eng.xy(cur,offset-prior))
                    check(pt==(xy(lines(cur),offset-prior,dists[chord]),),"native local interpolation differs")
                    if offset==middle_path_offset:
                        check(pt==(path[1],),"stock walk missed frozen source intermediate vertex")
                    elif offset in (0,total):
                        check(pt==(path[-1 if ((offset==total)^reverse) else 0],),"stock walk missed source endpoint")
                    checks.append([int(reverse),offset,walk,chord,prior,steps,sh(dj(pt))])
            chord=q13(path[0],path[2])
            straight_mid=xy((path[0],path[2]),dists[0],chord)
            rows.append({"shape_geometry_hash":sh(dj(path)),"pinned_input_physical_key_and_vertex_sha256":sh(dj((physical,node))),
                         "preserved_input_s5_words":dists,"detached_composite_word":total,
                         "incorrect_chord_would_move_interior":straight_mid!=path[1],
                         "stock_geometry_steps":shape_steps,"stock_native_cuts":len(checks),
                         "stock_controls_sha256":sh(dj(checks))})
        check(any(r["incorrect_chord_would_move_interior"] for r in rows),"shortcut negative did not discriminate")
        out[name]={"window_e7":WINDOWS[name],"selection_counts":dict(counts[name]),
                   "source_cut_scope_not_municipal_boundaries":True,"controls":rows,
                   "packed_s10_subsection_sha256":sh(section.wire),
                   "packed_complete_detached_parcel_sha256":sh(page),"parcel_bytes":len(page),
                   "native_normalization_steps":norm[3]}
        payloads[name+".NON_DRIVABLE.parcel-probe"]=page
    if output is not None:
        check(output.name.endswith(".NON_DRIVABLE") and output.parent.is_dir()
              and not output.parent.is_symlink() and not output.is_symlink() and not output.exists(),
              "expected new private detached carrier directory")
        output.mkdir(mode=0o700)
        for name,page in payloads.items():
            with (output/name).open("xb") as f:
                f.write(page)
            (output/name).chmod(0o600)
    return {"schema":SCHEMA,"release":"NO_GO","base_mp0_sha256":MF5,"source_osm_sha256":EXACT_XML,
            "unchanged_crosswalk_sha256":cross_sha,"road_ir_logical_sha256":receipts["logical_sha256"],
            "profiles":out,"stock_fingerprints":eng.stock_fingerprints,
            "used_signed16_shape_prefix_codec_from_pinned_mf005":True,
            "new_full_mp0_written":False,"native_file_open_or_route_tested":False,
            "curved_original_author_metric_universal":False,"no_s8_s9_or_intersection_written":True}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("repo","modules","ir","candidate","archive"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--samples",type=int,default=12)
    print(json.dumps(run(**vars(parser.parse_args())),indent=2,sort_keys=True))
