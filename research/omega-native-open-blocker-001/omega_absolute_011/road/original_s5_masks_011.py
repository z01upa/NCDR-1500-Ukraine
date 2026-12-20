#!/usr/bin/env python3
"""Original-edition pure data census, scoped to the prior local S5 cut.

The on-disk pair and S4 slot/side mapping are factual observations.  A row not
excluded by this particular model or direction marker is not an allowed route.
No mask generator, source-restriction writer, firmware or ISO output.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import file_digest
import importlib.util
import os
from pathlib import Path
import stat
import struct
import sys
import zlib

from cost_conservative_011 import (BASE, OLD_NATIVE_HELPER, TREE, canon, exact_head, hs,
                                  load_policy, need, verify_pin)

ISO_SUPPORT="f22747bd9b17e0396d613406823216e18b7146ef5197646dcbf55075c5c4725e"
EDGE=struct.Struct("<H4BHHI")
SECTIONS=struct.Struct("<5H")
RANGE=struct.Struct("<IHH")


def parse(raw):
    s4,n4,s5,n5,s6=SECTIONS.unpack_from(raw,16)
    need(46<=s4<=s5<=s6<=len(raw) and s5-s4==10*n4 and s6-s5==14*n5,
         "bad original S4/S5 range")
    return memoryview(raw)[s4:s5], tuple(EDGE.iter_unpack(memoryview(raw)[s5:s6]))


def measure(raw,stats,choose=False):
    nodes,edges=parse(raw)
    for flags,_,__,a,b,___,____,length in edges:
        stats["physical_s5"]+=1
        stats["raw_both_ff"]+=a==b==255
        stats["raw_both_zero"]+=a==b==0
        stats["raw_s5_unequal_endpoint_bytes"]+=a!=b
        stats["raw_s5_both_direction_markers"]+=(flags&0x300)==0x300
        stats["raw_s5_neither_direction_marker"]+=(flags&0x300)==0
        stats["raw_s5_exactly_one_direction_marker"]+=(flags&0x300) in (256,512)
        stats["raw_s5_class0_generic"]+=(flags&0x7f)==0
        stats["raw_s5_shape_flag"]+=bool(flags&0x8000)
    expected_endpoints=sum(2-int(bool(e[0]&0x1000))-int(bool(e[0]&0x2000)) for e in edges)
    seen=bytearray(len(edges))
    head=0
    incident=0
    example=None
    while 10*head<len(nodes):
        off=10*head
        d=nodes[off]&15
        need(1<=d<=8,"unexpected original S4 degree")
        wide=d>4
        pos=off+(4 if wide else 2)
        sidebits=nodes[off+1] if wide else nodes[off]>>4
        slots=struct.unpack_from("<"+"H"*d,nodes,pos)
        need(len(set(slots))==d,"same physical S5 referenced more than once at one head")
        active=(1<<d)-1
        model_rows=[]
        class_zero=[]
        for j,e in enumerate(slots):
            need(e<len(edges),"outside S5 array")
            side=(sidebits>>j)&1
            mask=(1<<side)
            row=edges[e]
            flags, m0, m1=row[0],row[3],row[4]
            if (flags&(0x1000<<side)) or row[5+side]!=head or seen[e]&mask:
                if flags&(0x1000<<side):
                    why="side mark points to an external endpoint"
                elif row[5+side]!=head:
                    why="S4 head points to a different physical S5 endpoint"
                else:
                    why="same physical endpoint already bound"
                raise ValueError("typed S4/S5 local bind: "+why)
            seen[e]|=mask
            incident+=1
            actual,other=(m1,m0) if side else (m0,m1)
            remaining=active^(1<<j)
            src=(actual & remaining).bit_count()
            marker=bool(flags&(0x100<<(1-side)))
            denied=src if marker else d-1
            if d>=2:
                stats["ordered_nonself_pairs"]+=d-1
                stats["local_cut_excluded_pairs"]+=denied
                stats["local_cut_not_excluded_pairs"]+=d-1-denied
                stats["matrix_only"]+=src if marker else 0
                stats["marker_only"]+=d-1-src if not marker else 0
                stats["both_exclusion_reasons"]+=src if not marker else 0
                stats["same_side_zero_clear_would_remove_exclusions"]+=src if marker else 0
                stats["opposite_side_lookup_changes_cut"]+=((actual^other)&remaining).bit_count() if marker else 0
                stats["current_slot_bit_unset_on_actual_mask"]+=not bool(actual&(1<<j))
                stats["upper_bits_outside_this_node_set"]+=bool(actual&~active)
            if choose and example is None and (flags&0x7f)==0 and 0<row[-1]<=0x100000:
                class_zero.append((j,e,side,flags,row[-1]))
            # Collapse native predicate to masks only for this exact junction,
            # retaining its opposite marker. No normalization into permissions.
            model_rows.append(actual&active if marker else active)
        if choose and example is None and len(class_zero)>=2:
            for a in class_zero:
                for b in class_zero:
                    if a[1]!=b[1] and not (model_rows[b[0]]&(1<<a[0])):
                        example=(head,a,b)
                        break
                if example is not None:
                    break
        asym=sum(((model_rows[i]>>j)&1)!=((model_rows[j]>>i)&1)
                 for i in range(d) for j in range(i))
        stats["unoriented_pairs_different_by_traversal_order"]+=asym
        stats["s4_heads"]+=1
        stats["head_degree_"+str(d)]+=1
        stats["heads_with_asymmetric_local_cut"]+=bool(asym)
        head+=1+int(wide)
    need(10*head==len(nodes) and incident==expected_endpoints,"missing/extra local physical endpoint")
    stats["checked_local_s4_s5_bindings"]+=incident
    return example


def describe_first_hold(raw):
    """Independently classify physical rows in the first refused parcel."""
    s4,heads,s5,n5,_=SECTIONS.unpack_from(raw,16)
    need(s5-s4==10*heads and n5>0,"not the expected complete original parcel")
    k=0
    counts=Counter()
    while k<heads:
        off=s4+10*k
        d=raw[off]&15
        need(1<=d<=8,"unfamiliar original physical head")
        wide=d>4
        sides=raw[off+1] if wide else raw[off]>>4
        for j in range(d):
            e=struct.unpack_from("<H",raw,off+(4 if wide else 2)+2*j)[0]
            need(e<n5,"reference outside expected S5 span")
            f=struct.unpack_from("<H",raw,s5+14*e)[0]
            x,y=struct.unpack_from("<HH",raw,s5+14*e+6)
            side=(sides>>j)&1
            matches=[not bool(f&(0x1000<<a)) and v==k for a,v in enumerate((x,y))]
            counts["slots_seen"]+=1
            if not matches[side]:
                counts["advertised_local_side_not_bound"]+=1
                if matches[1-side]:
                    counts["opposite_side_bound"]+=1
                else:
                    counts["neither_side_bound_to_head"]+=1
        counts["heads_seen"]+=1
        k+=1+int(wide)
    need(k==heads and counts["advertised_local_side_not_bound"]>0,
         "first-hold alternative model did not reproduce typed bind failure")
    return dict(counts)


def actual_original_numeric(repo,modules,key,raw,case):
    p=repo/TREE/"omega_absolute_006/s10_author_atoms_mf6.py"
    verify_pin(p,OLD_NATIVE_HELPER)
    sys.path.insert(0,str(p.parent))
    spec=importlib.util.spec_from_file_location("_omega011_original_cost_input",p)
    old=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    native,*_=old.helpers(repo,modules)
    policy=load_policy(repo,modules)
    normalized=native.norm(raw)
    head,a,b=case
    edges=[]
    for slot,e,side,flags,word in (a,b):
        pack,modes=native.pack_score(normalized,(key,e),flags,word)
        need(len(modes)==4 and all(row["cost16_native"]==policy.pack(word)[j] for j,row in enumerate(modes)),
             "actual original class-zero generic data differs")
        for j,row in enumerate(modes):
            w=row["cost16_native"]
            score=[(k,side0,mask,policy.score(w,k))
                   for k,mask in enumerate(policy.selectors) for side0 in (0,1)]
            import json
            need(row["opt_score_count"]==len(score) and
                 row["exact_score_sha256"]==hs(json.dumps(score).encode()) and
                 all(policy.score(w,k)==1 for k in (7,8,9)),
                 "actual original integrated lower-score component differs")
        edges.append({"flags_type_low7":flags&0x7f,"length_word":word,
                      "two_side_checked_generic_and_scores":modes})
    return {"typed_site_fingerprint":hs(canon([key,head,[list(a[:3]),list(b[:3])]])),
            "both_original_physical_records":edges,"generic_calls":8,"scorer_calls":160,
            "selected_local_cut_not_excluded_direction_not_permission":True,
            "live_provider":False,"route_calculated":False}


def replay(repo,cd,p,modules=None,report_first_hold=False):
    loc=repo/TREE/"map_factory_004/resource_coherence.py"
    verify_pin(loc,ISO_SUPPORT)
    spec=importlib.util.spec_from_file_location("_omega011_stock_iso_support",loc)
    code=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(code)
    h=code.helpers(repo)
    need(cd in code.PIN_ISOS,"unknown or service disc; no fallback")
    counts=Counter()
    positive=None
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 64*2048<st.st_size<=1<<30,"bad physical source extent")
        need(file_digest(f,"sha256").hexdigest()==code.PIN_ISOS[cd],"wrong original ISO pin")
        paths=code.directories(f,h,st.st_size)
        mp0,=[row for key,row in paths.items() if key.endswith(".MP0")]
        start,size,redirect=mp0
        need(not redirect and size<=512<<20 and start+size<=st.st_size,"invalid MP0 source extent")
        f.seek(start)
        header=f.read(114)
        n=struct.unpack_from("<I",header,86)[0]
        need(header[:13]==b"(*$SIEMENS&^)" and 0<n<=65535 and
             n==struct.unpack_from("<H",header,112)[0] and 114+28*n<=size,"not exact MP0 catalogue")
        cat=f.read(24*n)
        spans=[]
        for k in range(n):
            off,logical,stored=RANGE.unpack_from(cat,24*k+16)
            need(114+24*n<=off and 0<stored<=logical<=65535 and logical>=46 and off+stored<=size,
                 "original parcel extent")
            spans.append((off,stored,logical,k))
        for i,(off,stored,logical,k) in enumerate(sorted(spans)):
            need(i==0 or prev<=off,"overlapping physical MP0 parcel")
            prev=off+stored
            f.seek(start+off)
            raw=f.read(stored)
            need(len(raw)==stored,"truncated original parcel")
            if stored<logical:
                obj=zlib.decompressobj()
                raw=obj.decompress(raw,logical+1)
                need(len(raw)==logical and obj.eof and not obj.unused_data and not obj.unconsumed_tail,
                     "parcel decompress extent")
            try:
                candidate=measure(raw,counts,modules is not None and
                                  (positive is None or (logical,k)<positive[:2]))
            except ValueError as failure:
                fingerprint=hs(canon([cd,k]))
                if report_first_hold and str(failure).startswith("typed S4/S5 local bind"):
                    end=os.fstat(f.fileno())
                    need((st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
                         (end.st_size,end.st_mtime_ns,end.st_ctime_ns),"source changed during refusal")
                    return {"edition":cd,"iso_sha256":code.PIN_ISOS[cd],
                            "held_not_full_census":True,"catalogue_parcels":n,
                            "first_refused_parcel_fingerprint":fingerprint,
                            "reason":str(failure),"refused_parcel_independent_direct_wire":describe_first_hold(raw),
                            "no_mask_or_topology_authoring_from_this_hold":True}
                raise ValueError(f"edition {cd}, parcel fingerprint "+fingerprint+
                                 ": "+str(failure)) from failure
            if candidate is not None:
                positive=(logical,k,raw,candidate)
        end=os.fstat(f.fileno())
        need((st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(end.st_size,end.st_mtime_ns,end.st_ctime_ns),
             "source changed during observation")
    need(counts["ordered_nonself_pairs"]==counts["local_cut_not_excluded_pairs"]+
         sum(counts[k] for k in ("matrix_only","marker_only","both_exclusion_reasons")),
         "pair-reason accounting")
    result={"edition":cd,"iso_sha256":code.PIN_ISOS[cd],"mp0_catalogue_sha256":hs(cat),
            "physical_parcels":n,"counts":dict(counts),"mask_offsets_relative_to_physical_s5":[4,5]}
    if modules is not None:
        need(positive is not None,"no authentic class-zero local candidate in pinned original")
        result["actual_original_local_numeric_control"]=actual_original_numeric(repo,modules,*positive[1:])
    return result


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--original",action="append",required=True,metavar="ID=PINNED_ISO")
    p.add_argument("--native-7184-modules",type=Path)
    p.add_argument("--aggregate-holds", action="store_true")
    a=p.parse_args()
    try:
        exact_head(a.repo,BASE)
        entries=sorted(x.split("=",1) for x in a.original)
        need(all(len(x)==2 and x[0] and x[1] for x in entries) and
             len({row[0] for row in entries})==len(entries),"assign unique source edition IDs")
        need(not a.native_7184_modules or any(cd=="7184" for cd,_ in entries),
             "native original numerical control requires exact media 7184")
        originals=[replay(a.repo,cd,Path(name),
                          a.native_7184_modules if cd=="7184" else None,a.aggregate_holds)
                   for cd,name in entries]
        print(canon({"schema":"omega011-original-local-s5-mask-census",
                     "release":"NO_GO","new_native_permission_rule":False,
                     "stock_local_predicate_transcription_only":True,
                     "live_route_run":False,"originals":originals}).decode())
    except (ValueError,OSError,struct.error,zlib.error) as e:
        p.exit(2,"HELD: "+str(e)+"\n")


if __name__=="__main__":
    main()

