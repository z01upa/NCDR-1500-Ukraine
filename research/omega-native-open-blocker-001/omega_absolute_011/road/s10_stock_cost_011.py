"""Actual donor and newly compiled S10 local producer/scorer comparison.

Reads real exact pages and invokes previously pinned, unchanged numerical
routines, not FILESYS, CoLocation, a driver, or a route engine.
"""
import json
import struct
import sys

from cost_conservative_011 import (
    KNOWN_CONSTANT_OPTIONS, OLD_NATIVE_HELPER, TREE, canon, hs, need, verify_pin,
)


def actual(a,source,common,policy,pages,shaped):
    repo=a.repo_009.resolve()
    previous=repo/TREE/"omega_absolute_006/s10_author_atoms_mf6.py"
    verify_pin(previous,OLD_NATIVE_HELPER)
    sys.path.insert(0,str(previous.parent))
    helpers=common.load_module("_omega011_s10_score_stock",previous)
    native,_,_,xy,_=helpers.helpers(repo,a.modules)
    need(tuple(v[1][0] for v in native.tables)==policy.divisors and
         tuple(v[2][0] for v in native.tables)==policy.biases, "stock speed tables/host policy differ")
    # Two disjoint genuine local pages. Select smallest physical fixtures
    # deterministically; public evidence retains only ordinal fingerprints.
    chosen=[]
    for key,parts in sorted(shaped.items(),key=lambda r:(len(pages[r[0][0]].raw),*r[0])):
        if all(key[0]!=k[0] for k,_ in chosen):
            chosen.append((key,parts))
        if len(chosen)>=2:
            break
    need(len(chosen)==2,"not enough independent actual compacted parcels")
    presented=[]
    for (p,e),parts in chosen:
        parts=sorted(parts)
        _,_,_,_,offset,size,stored=source.catalogue[p]
        raw_before=source.wire.inflate(source.donor[offset:offset+stored],size)
        before=native.norm(raw_before)
        after=native.norm(pages[p].raw)
        path=pages[p].paths[e]
        native_line,steps=native.stock_vertices(after,e,3)
        need(xy(native_line)==path, "unchanged decoder did not find actual new shape")
        words=tuple(native.chord(native_line[k*12:(k+2)*12],path[k:k+2]) for k in (0,1))
        need(words==tuple(row[2] for row in parts), "native chord metric differs from preserved atom words")
        total=pages[p].edges[e]["length_word"]
        need(total==sum(words) and struct.unpack_from("<I",after[2],e*16+12)[0]==total,
             "actual physical combined record length mismatch")
        operands=[(before,j,0,word) for _,j,word in parts]+[(after,e,0x8000,total)]
        local=[]
        for section,j,f,word in operands:
            _,native_rows=native.pack_score(section,(p,j),f,word)
            need(len(native_rows)==4, "unobserved speed mode")
            for mode,row in enumerate(native_rows):
                packed=row["cost16_native"]
                need(packed==policy.pack(word)[mode] and row["raw_u32_read"]==word,
                     "native generic mode disagreed with exact wire oracle")
                entries=[(opt,side,mask,policy.score(packed,opt))
                         for opt,mask in enumerate(policy.selectors) for side in (0,1)]
                need(row["opt_score_count"]==len(entries) and
                     row["exact_score_sha256"]==hs(json.dumps(entries).encode()),
                     "stock scores not produced by exact originally projected bytes")
            local.append(native_rows)
        samples=[]
        for mode in range(4):
            u,v,w=[rs[mode]["cost16_native"] for rs in local]
            need(u+v==w, "stock generic packed costs changed")
            rows=[]
            for opt in range(10):
                x,y,z=(policy.score(k,opt) for k in (u,v,w))
                need(z-x-y==(-1 if opt in KNOWN_CONSTANT_OPTIONS else 0),
                     "stock scoring counterexample expected but not reproduced")
                rows.append([opt,[x,y],z,z-x-y])
            samples.append({"mode":mode,"stock_generic_words":[u,v,w],"stock_scoring":[*rows]})
        presented.append({"physical_pair_fingerprint":hs(canon([p,[q[1] for q in parts],e])),
                          "operand_lengths":[*words,total],"actual_shape_decoder_steps":steps,
                          "all_stock_mode_score_samples":samples})
    return {"actual_pair_cases":presented,"expected_constant_options":list(KNOWN_CONSTANT_OPTIONS),
            "two_actual_local_parcels":len(chosen)==2,
            "native_edge_stage_calls":len(chosen)*3*4,
            "native_score_stage_calls_two_sides":len(chosen)*3*4*10*2,
            "same_stock_numbers_both_endpoint_sides_checked":True,
            "stock_fingerprints":native.stock_fingerprints,"live_stock_provider":False,
            "route_evaluated":False}

