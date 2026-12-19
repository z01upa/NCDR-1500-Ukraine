"""Bounded original interparcel S10 controls; match counterparts before examining S5 length."""
from __future__ import annotations
import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import struct

from road_ir_readback_mf6 import ROOT, check, dj
from s10_author_atoms_mf6 import helpers, sh


def scan(repo, modules, media_dir, editions=None):
    engine,_,pick,vertices,xy=helpers(repo,modules)
    from s10_native_shape_controls import ORIGINALS
    import s5_common as common
    base=repo/ROOT
    reads=common.sources(base,repo/"research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py",
                         base/"genesis_003/map_factory_length.py")
    def edition(n):
        common.MEDIA[str(n)] = ORIGINALS[n]
        mp0=common.disc_member(media_dir/f"CD_{n}.iso",str(n),reads)
        table=common.layout(mp0,reads)
        bbox=[struct.unpack_from("<4i",mp0,114+24*p) for p in range(len(table))]
        # The opposite local S4 anchor is inside its paragraph box. A box is
        # only a search accelerator; the complete ordered endpoints remain the key.
        @lru_cache(maxsize=16)
        def raw(p):
            off,sz,stored=table[p]
            return reads[1](mp0[off:off+stored],sz)[1]
        @lru_cache(maxsize=8)
        def rows(p):
            return tuple(reads[6](raw(p),p,reads[5]))
        @lru_cache(maxsize=4096)
        def containing(pt):
            x,y=pt
            return tuple(p for p,(l,b,r,t) in enumerate(bbox) if l<=x<=r and b<=y<=t)
        def replay(p,row):
            e,f,details,length,path,_=row
            norm=engine.norm(raw(p))
            line,shape_steps=engine.stock_vertices(norm,e,len(path))
            check(vertices(line)==path and struct.unpack_from("<I",norm[2],16*e+12)[0]==length,
                  "local original S4/S2/S10 re-read differs from exact original")
            d=tuple(engine.chord(line[12*k:12*k+24],path[k:k+2]) for k in range(len(path)-1))
            if min(d)<1:
                return None
            cuts=[]
            for reverse in (False,True):
                # Probe on the measured chord domain as well as the stored S5
                # endpoint. The two extents are deliberately not conflated.
                steps=range(len(d)-1,-1,-1) if reverse else range(len(d))
                first=d[next(iter(steps))]
                seen=set((0,first,first+1,sum(d),length))
                for x in sorted(seen):
                    walk,seg,prior,buf,t=pick(engine,line,d,x,reverse)
                    pos=vertices(engine.xy(buf,x-prior))
                    check(pos==(xy(vertices(buf),x-prior,d[seg]),),"stock interpolation differs; no numeric substitution")
                    delta=None
                    if x in (0,sum(d)):
                        end=path[-1 if ((x==sum(d))^reverse) else 0]
                        delta=tuple(a-b for a,b in zip(pos[0],end,strict=True))
                        # Signed stock XY conversion adds +0.5 before truncation.
                        # Western-hemisphere exact endpoints can advance by one
                        # integer lattice unit even though the *decoded* points
                        # remain exact. Never alter either original or output.
                        check(delta==tuple(int(t<0) for t in end),
                              "observed endpoint deviation differs from the native signed rounding model")
                    cuts.append({"rev":int(reverse),"at":x,"piece":seg,"prior":prior,"walk":walk,
                                 "endpoint_error_e5_units_if_at_chord_endpoint":delta,
                                 "stock_step_count":t,"position_sha256":sh(dj(pos))})
            return {"parcel":p,"s5":e,"foreign_end":0 if f&0x1000 else 1,
                    "vertex_count":len(path),"vertices_sha256":sh(dj(path)),
                    "actual_stored_word":length,"native_integer_chord_words":d,
                    "native_s10_steps":shape_steps,"native_position_controls":cuts}
        # 48 deterministic starts. Counterpart candidates may be in any box,
        # even though seed search is bounded to these original catalogued starts.
        sample=sorted({((len(table)-1)*k)//47 for k in range(48)})
        seen=set()
        count=Counter()
        positive=None
        negative={}
        for p in sample:
            count["seed_parcels_examined"]+=1
            for row in rows(p):
                e,f,op,length,path,_=row
                side=f&0x3000
                if side not in (0x1000,0x2000) or not 3<=len(path)<=9 or path[0]==path[-1]:
                    continue
                key=(p,e)
                if key in seen:
                    continue
                seen.add(key)
                count["eligible_curved_seed_edges"]+=1
                foreign=0 if side==0x1000 else -1
                at=containing(path[foreign])
                if len(at)>32:
                    count["overlapping_box_bound_held"]+=1
                    continue
                all_mates=[]
                typed=[]
                for q in at:
                    if q==p:
                        continue
                    for b in rows(q):
                        _,g,o,_,bpath,_=b
                        if not (g&0x3000 in (0x1000,0x2000) and bpath[0]==path[0] and bpath[-1]==path[-1]):
                            continue
                        all_mates.append((q,b))
                        if g&0x3000 == (side^0x3000) and g&~0xb000==f&~0xb000 and o==op:
                            typed.append((q,b))
                count["at_least_one_coordinate_only_mate"]+=bool(all_mates)
                if len(all_mates)>1:
                    count["coordinate_only_ambiguous"]+=1
                if len(typed)!=1:
                    count["typed_candidate_count_not_one"]+=1
                    if all_mates and not typed:
                        negative.setdefault("coordinate_not_a_typed_counterpart", {
                            "p":p,"ordinal":e,"coordinate_candidates":len(all_mates),"typed_candidates":0})
                    continue
                q,b=typed[0]
                seen.add((q,b[0]))
                count["unique_opposite_locality_and_type"]+=1
                if b[4]!=path or b[3]!=length:
                    category=("different_geometry" if b[4]!=path else "different_metric_word")
                    negative.setdefault(category,{"p":p,"ordinal":e,"other_p":q,"other_ordinal":b[0],
                       "original_words":[length,b[3]],"ordered_geometry_equal":b[4]==path})
                    continue
                if positive is None:
                    a1,b1=replay(p,row),replay(q,b)
                    if a1 is not None and b1 is not None:
                        compare=lambda c:[(r["rev"],r["at"],r["piece"],r["prior"],r["position_sha256"],r["endpoint_error_e5_units_if_at_chord_endpoint"])
                                          for r in c["native_position_controls"]]
                        check(compare(a1)==compare(b1),"native counterpart position witness diverges")
                        positive={
                            "both_physical_rows":(a1,b1),"positions_equal":True,
                            "counterpart_selected_without_reading_length_or_interior_shape":True,
                            "same_source_osm_identity_proven":False,
                        }
                if positive is not None and negative:
                    break
            if positive is not None and negative:
                break
        return {"verified_iso_sha256":ORIGINALS[n][0],"verified_mp0_sha256":ORIGINALS[n][3],
                "profile":n,"actual_scan_counts":dict(count),"positive_native_dual_row":positive,
                "negative_counterexamples":negative,
                "scope":"bounded OEM ordered geometry and numerical leaves, not global route or changed writer"}
    ids=sorted(ORIGINALS) if editions is None else tuple(editions)
    check(len(ids)==len(set(ids)) and all(i in ORIGINALS for i in ids), "only eight pinned standard originals")
    output={str(n):edition(n) for n in ids}
    western=sum(
        cut["endpoint_error_e5_units_if_at_chord_endpoint"]==(1,0)
        for r in output.values() if r["positive_native_dual_row"] is not None
        for side in r["positive_native_dual_row"]["both_physical_rows"]
        for cut in side["native_position_controls"]
    )
    return {"schema":"omega006-original-interparcel-s10-v1","release":"NO_GO",
            "signed_western_interpolation_endpoint_plus_one_cases":western,
            "data":output,"native_counterpart_edition_count":sum(v["positive_native_dual_row"] is not None for v in output.values()),
            "full_native_session":False,"oem_same_source_id_inferred":False,
            "autofix_or_reconstruction_applied":False,"stock_fingerprints":engine.stock_fingerprints}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("repo","modules","media_dir"):
        p.add_argument(n,type=Path)
    p.add_argument("--editions",nargs="+",type=int)
    print(json.dumps(scan(**vars(p.parse_args())),indent=2,sort_keys=True))
