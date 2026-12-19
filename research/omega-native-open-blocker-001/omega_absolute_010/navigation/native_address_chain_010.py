"""Original, exact-input city/address range to stock position and local arm filter.

Host resolves the exact read-only CTY/CT/CL/RT/RL/RD hierarchy; unchanged
NavigationRem processes the native table/order and numeric cuts. Verified
component chain, not FILESYS, a live address API, CoLocation or route search.
"""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import file_digest
from collections import Counter
from pathlib import Path
import json
import struct
import sys

from turn_filter_010 import (BASE, IMG, TREE, digest, execute_groups, filehash, load,
                             need, pinned, turn_runtime, w32)

ZIP1 = Path("research/omega-writer-convergence/autonomous/modules/ncdr_mac/zip1.py")
ZIP1_PIN = "adc50161475e32238528e1c79c8c57850c13e41c2a463a7fe56ddc71ec081a94"
METADATA = "genesis_001/regional_metadata.py"
METADATA_PIN = "bffd77213d97052f93916b3068ed1617daa407cd672fa3f15fa2fd570d13a954"
STREET_CHAIN = "map_factory_003/native_street_chain.py"
STREET_CHAIN_PIN = "cec7969009a752a79c6a7bdc293b3b6f3bc4f3be1fe9e0c06cb1e36bf908c63f"
ORIGINAL = {
    "BNLZ.MP0": "5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a",
    "BNLZ.CTY": "c18a135b1ae7c1bca715bd426a01bff2d508bf34e4b961163581b535898e7da7",
    "BNL.RD": "b29a7781ce0989b3beab49c2801010f83ba0b61b210937b9d911cc57556cc828",
    "BNLZ.CT": "9990cee38cc61e8c09996aa6f323445c921ce77c71cb73803e28c78671b77625",
    "BNLZ.CL": "2dd12daeb7466175395a8b3db1db798ee59dc4f84eab3c9b293ad0293c148f0c",
    "BNLZ.RT": "70ab0c9e5867695ec806106298e592a2ed0b2e96bf71c497308c4338036eac53",
    "BNLZ.RL": "2f8bd9cd5022503289d8721a934222046539db7b0f383c47ce0cd9510f6160ff",
}
# Exact chosen witness tuples: display city key, primary CTY name, full RL
# label, physical RD ordinal, local query, expected numeric section.
CONTROLS = (
    ("shared_stem_Delft",b"DELFT",b"DELFT",b"MARKT",357983,3,8),
    ("qualified_Emmen_curve",b"EMMEN(NL,DRENTHE)",b"EMMEN",b"MARKTPLEIN",513050,3,8),
    ("opposed_parity_selector",b"VEGHEL",b"VEGHEL",b"VAN LIMBURG STIRUMSTRAAT",315653,9,8),
    ("wide_S9_curve",b"FROIDMONT,TOURNAI(HAINAUT)",b"FROIDMONT,TOURNAI",b"CROIX DE PIERRE;RUE",61062,393,9),
    ("query_matches_second_parcel_only",b"FONTAINE-VALMONT,MERBES-LE-CH\xc2TEAU",
     b"FONTAINE-VALMONT,MERBES-LE-CH\xc2TEAU",b"PAUL PASTUR;RUE",75426,36,8),
)
H = struct.Struct("<HII")
N = struct.Struct("<BIBII")
CL = struct.Struct("<I36sI")
RL = struct.Struct("<I3x46s8x")
RD = struct.Struct("<IIiiii36s")
GRD = bytes([0xBF])*16
WIDTH = {7:7,8:11,9:13}
COLL = {7:(0xFFFBD8,0xFFFC7A),8:(0xFFFD20,0xFFFE46),9:(0xFFFF80,0x10000A6)}


def packi(*vals):
    return struct.pack("<"+"I"*len(vals),*vals)


def label(raw):
    text,sep,padding=raw.partition(b"\0")
    need(text and sep and not any(padding), "bad or ambiguous exact text field")
    return text


def read_original(repo, original):
    meta=load(repo/TREE/METADATA,METADATA_PIN)
    codec=load(repo/ZIP1,ZIP1_PIN)
    with original.open("rb") as f:
        iso_pin=file_digest(f,"sha256").hexdigest()
        need(iso_pin==meta.ISOS["7184"],"exact original BeNeLux ISO required")
        pvd=meta.read(f,32768,2048)
        need(pvd[:7]==b"\x01CD001\x01","missing original primary volume")
        root=meta.directory(f,meta.ir(pvd[156:190]))
        db=meta.directory(f,root["DB"])
        resources={}
        for name,pin in ORIGINAL.items():
            raw=meta.read(f,*db[name])
            need(digest(raw)==pin,"wrong original member hash: "+name)
            resources[name.split(".")[-1]]=(codec.decode_bytes(raw,max_logical_bytes=80<<20)[1]
                                            if raw.startswith(b"zip\1") else raw)
    physical_types={"CT":(20,N.size),"CL":(19,CL.size),"CTY":(3,178),
                    "RT":(22,0),"RL":(21,RL.size),"RD":(4,RD.size)}
    body={}
    for kind,(typ,width) in physical_types.items():
        raw=resources[kind]
        code,count,length=H.unpack_from(raw,84)
        need(code==typ and length==len(raw) and (not width or len(raw)==94+count*width),
             "wrong typed address resource: "+kind)
        body[kind]=memoryview(raw)[94:]
    return iso_pin,resources,body


def single_trie_terminal(nodes, key, domain_count):
    """Find one leaf, requiring an unambiguous, original node and list interval."""
    need(nodes and len(nodes)%N.size==0 and key and b"\0" not in key, "invalid name tree input")
    at=used=0
    nslots=len(nodes)//N.size
    for _ in range(len(key)+2):
        _,child,n,prefix,count=N.unpack_from(nodes,at*N.size)
        need(0<=prefix<=prefix+count<=domain_count, "name range outside physical CL/RL")
        if n==0:
            need(child==0,"nonzero child in original terminal")
            return (prefix,used) if count==1 else (None,used)
        need(at<child<child+n<=nslots,"invalid name tree child extent")
        wanted=key[used] if used<len(key) else 0
        matches=[i for i in range(child,child+n) if nodes[i*N.size]==wanted]
        need(len(matches)<=1,"duplicate same-character child")
        if not matches:
            return None,used
        at=matches[0]
        used+=int(wanted!=0)
    raise ValueError("non-terminating name traversal")


def resolve(body, city_name, canonical, full_road):
    c,ct_used=single_trie_terminal(body["CT"],city_name,len(body["CL"])//CL.size)
    if c is None:
        return None,"no_exact_city"
    cl_at=c*CL.size
    city,cl_name,offset=CL.unpack_from(body["CL"],cl_at)
    if label(cl_name)!=city_name:
        return None,"no_exact_city"
    cty=body["CTY"][178*city:178*(city+1)]
    need(len(cty)==178 and w32(cty,0)==city and label(bytes(cty[34:70]))==canonical,
         "CL→CTY ordinal and canonical name mismatch")
    rt=body["RT"]
    need(offset+12<=len(rt),"CL RT extent")
    a,b,n=struct.unpack_from("<III",rt,offset)
    need(a<=b<len(body["RL"])//RL.size and n>0 and offset+12+N.size*n<=len(rt),
         "unrecognized RT partition extent")
    i,rt_used=single_trie_terminal(rt[offset+12:offset+12+n*N.size],full_road,b-a+1)
    if i is None:
        return None,"no_exact_street"
    rl_at=(i+a)*RL.size
    owner,rl_name=RL.unpack_from(body["RL"],rl_at)
    if label(rl_name)!=full_road:
        return None,"unique_prefix_is_not_exact_RL_label"
    rd=bytes(body["RD"][owner*RD.size:(owner+1)*RD.size])
    need(len(rd)==RD.size and w32(rd,0)==city and full_road.startswith(label(rd[24:])),
         "RL→RD ordinal ownership or exact reviewed stem mismatch")
    return (owner,rd,dict(city_CTY_ordinal=city,original_CL_ordinal=c,original_RL_ordinal=a+i,
                           CT_consumed_prefix_length=ct_used,RT_consumed_prefix_length=rt_used,
                           CL_row_sha256=digest(body["CL"][cl_at:cl_at+CL.size]),
                           CTY_row_sha256=digest(cty),RL_row_sha256=digest(body["RL"][rl_at:rl_at+RL.size]),
                           RD_row_sha256=digest(rd))),None


def owner_footprints(na,mp,owners):
    # Open every original physical parcel. Independent exact wire footprint;
    # not a spatial bounding-box guess or a successful provider status.
    counts={x:Counter() for x in owners}
    raw=0
    needles={owner:packi(owner) for owner in owners}
    for p in range(w32(mp,86)):
        page=na.parcel(mp,p)
        raw+=1
        for s,w in WIDTH.items():
            data,_=na.table(page,s)
            for k,b in needles.items():
                count=0
                at=-1
                while (at:=data.find(b,at+1))!=-1:
                    if at%w==3:
                        count+=1
                if count:
                    counts[k][(p,s)]=count
    return counts,raw


def traverse(m,mp,rd):
    na,S,F,_=m
    make=F["make"]; nd, out, stack=(F[x] for x in ("NODE","OUT","STACK"))
    n=w32(mp,86)
    need(n==7766 and struct.unpack_from("<H",mp,112)[0]==n,"unrecognized original parcel catalogue")
    rect_wires=[mp[114+24*i:130+24*i] for i in range(n)]
    all_boxes=tuple(struct.unpack("<4i",data) for data in rect_wires)
    need(all(a<=c and b<=d for a,b,c,d in all_boxes),"invalid MP0 box")
    x,y,dx,dy=struct.unpack_from("<4i",rd,8)
    need(dx>=0 and dy>=0,"invalid original road name extent")
    data,v=F["run"](rd,*S.RD_RECT,dict(r11=nd+8,r12=out),0x44,
                     stop=S.RD_RECT[1]+2,setup=lambda vm:vm.put(out,bytes([0xB3])*0x44),budget=150)
    rect=struct.unpack_from("<4i",data,0x34)
    need(rect==(x,y,x+dx,y+dy) and data[:0x34]==bytes([0xB3])*0x34,"native RD extent")
    expected=S.preorder_hits(all_boxes,rect)
    w,_=F["run"](b"",*S.WORLD,dict(r4=out),32,budget=150)
    normal_steps=0
    # The physical table is immutable. Verify the exact bytes coincide with
    # the native rectangle layout for all hit rows; carry the full catalogue.
    for p in expected:
        raw,vm=F["run"](rect_wires[p],*S.MP0_RECT,dict(r4=out,r5=nd),16,budget=150)
        need(raw==rect_wires[p],"native MP0 rectangle normalization changed original words")
        normal_steps+=vm.steps

    parent=make()
    class Traverse(type(parent)):
        def read(self,addr,size):
            if S.G0<=addr and addr+size<=S.G1:
                need(all(addr+i in self.mem for i in range(size)),"tree globals not initialized by stock")
                return bytes(self.mem[addr+i] for i in range(size))
            return super().read(addr,size)
    v=Traverse(parent.rom); v.base=parent.base
    cap=500
    need(len(expected)<cap,"bound traversal output")
    def setup(a):
        a.put(S.TABLE,b"".join(rect_wires))
        a.put(S.QUERY,struct.pack("<4i",*rect))
        a.put(S.DIRECTORY,packi(S.TABLE))
        a.put(S.ROOT_BOUNDS,w)
        a.put(stack+0x10,packi(S.ROOT_BOUNDS,out,*S.TREE_CALLBACKS,cap))
        a.put(out+2*cap,GRD)
    output,_=v.run(b"",entry=S.TREE[0],allowed=S.TREE,allowed_extra=S.TREE_EXTRA,
                   abi=dict(r4=2,r5=S.DIRECTORY,r6=n,r7=S.QUERY),setup=setup,
                   budget=500000,output_size=2*cap+len(GRD))
    count=v.regs()["r0"]
    got=tuple(w for w, in struct.iter_unpack("<H",output[:2*count]))
    need(got==expected and output[-len(GRD):]==GRD,"stock original search order or extent drift")
    return got,dict(native_order_count=count,stock_steps=v.steps,
                    confirmed_rectangle_load_steps=normal_steps,
                    original_tree_order_sha256=digest(output[:2*count]))


def oracle_append(na, records, p, sect, wire, owner):
    """Independent owner/edge join and original one-sided numeric merge order."""
    w=WIDTH[sect]
    hits=0
    for i in range(0,len(wire),w):
        raw=wire[i:i+w]
        edge,tag,own=na.split(raw)
        if own!=owner:
            continue
        hits+=1
        need(tag==0 and edge<4096,"unsupported authentic owner-address row domain")
        key=p<<12|edge
        modes,ends,_,_=na.expected_range(raw,sect)
        record=(list(modes),list(ends),[sect if k!=3 else 0 for k in modes])
        if key not in records:
            records[key]=record
        else:
            modes,ends,kinds=record
            need(sect in (8,9) and modes.count(3)==1,
                 "unsupported repeat numeric record: require independent merge proof")
            i=1 if modes[0]==3 else 0
            seen,prior_ends,prior_kinds=records[key]
            need(seen[i]==3,"overwriting a populated range excluded from witness domain")
            seen[i]=modes[i]; prior_ends[i]=ends[i]; prior_kinds[i]=kinds[i]
    return hits


def collect(m,mp,order,owner,footprint):
    na,_,F,_=m
    node,out,stack=(F[x] for x in ("NODE","OUT","STACK"))
    need({p for p,s in footprint}<=set(order),"native ND extent does not cover all this original RD's physical rows")
    records={}
    prior=b""
    cap=sum(footprint.values())+1
    need(1<cap<=256,"address candidate needs unsupported capacity")
    counts=Counter()
    for p in order:
        page=na.parcel(mp,p)
        for sect in (7,8,9):
            wire,n=na.table(page,sect)
            if not n:
                continue
            old=len(prior)//52
            found=oracle_append(na,records,p,sect,wire,owner)
            need(found==footprint.get((p,sect),0),"physical original RD footprint differs")
            norm,steps=na.normalize(F["make"],node,out,sect,wire,n)
            def setup(v):
                v.put(stack+0x10,packi(out,old,cap-old))
                v.put(out,prior)
                v.put(out+52*cap,GRD)
            data,v=F["run"](norm,*COLL[sect],dict(r4=node,r5=n,r6=p<<12,r7=owner),
                52*cap+len(GRD),setup=setup,allowed_extra=(na.LOOKUP,na.LEAF),
                budget=125*n+420)
            total=len(records)
            need(v.regs()["r0"]==total-old and data[52*total:52*cap]==bytes(52*(cap-total))
                 and data[-len(GRD):]==GRD,"stock carries ordered buffer incorrectly")
            for idx,(key,(modes,ends,kinds)) in enumerate(records.items()):
                item=data[52*idx:52*(idx+1)]
                need(struct.unpack_from("<II",item)==(key,owner) and na.ranges(item[8:28])==
                     (tuple(modes),tuple(ends)), "stock cumulative native candidate differs from original oracle")
            counts.update({"S"+str(sect)+"_native_collector_calls":1,
                "S"+str(sect)+"_owned_wire_rows":found,"stock_normalizer_steps":steps,
                "stock_collector_steps":v.steps})
            prior=data[:52*total]
    return prior,records,dict(sorted(counts.items()))


def exact_matches(records,q):
    return [(i,k,x) for i,(k,(modes,ends,_)) in enumerate(records.items())
            for x,(mode,(a,b)) in enumerate(zip(modes,ends))
            if (mode==2 or mode in (0,1) and mode==q%2) and min(a,b)<=q<=max(a,b)]


def candidate_choice(m, blob, records, q):
    _,_,F,_=m
    nd,o,stack=(F[x] for x in ("NODE","OUT","STACK"))
    matches=exact_matches(records,q)
    def setup(v):
        v.put(o,packi(0,999999,0,0xFEC0FFEE)+GRD)
        v.put(stack+0x14,packi(nd,len(blob)//52))
        v.put(stack+0x50,packi(o+12))
    stop=0x101EB94 if matches else 0x101EB82
    result,v=F["run"](blob,0x101EA56,stop-2,
        dict(r8=q,r11=o+8,r12=o+4,r13=o),16+len(GRD),stop=stop,setup=setup,
        budget=170*len(records)+220)
    exact,upper,low,key=struct.unpack_from("<IIII",result)
    need(result[-len(GRD):]==GRD and exact==bool(matches),"stock candidate exact/extent drift")
    if matches:
        i,want,side=matches[0]
        need(key==want and v.regs()["r9"]==side and v.regs()["r10"]==i,
             "actual stock matched candidate/side differs from original-witness order")
        return (i,key,side),dict(stock_steps=v.steps,exact=True,
                eligible_candidate_sides=len(matches),matched_candidate_slot=i,matched_parity_side=side)
    need(key==0xFEC0FFEE,"native miss wrote a false physical key")
    return None,dict(stock_steps=v.steps,exact=False,lower_bound_present=low!=0,
                     upper_bound_present=upper!=999999,key_untouched=True)


def f32(x):
    return struct.unpack("<f",struct.pack("<f",x))[0]


def bin_value(a,b,q):
    return int(f32(f32(f32(q-a)/f32(b-a))*f32(6))+0.5)+1


def quantizer(m,blob,records,choice,q,enabled):
    """Run original numeric row scan by the actual chosen key, not post-scan operands."""
    na,_,F,_=m
    n,o,s=(F[i] for i in ("NODE","OUT","STACK"))
    ix,key,matching_side=choice
    mode,ranges,sections=records[key]
    numeric=[(side,a,b) for side,(a,b) in enumerate(ranges)
             if a!=b and min(a,b)<=q<=max(a,b)]
    want=4 if not numeric or not enabled else bin_value(numeric[0][1],numeric[0][2],q)
    v=F["make"]()
    alt=((0x10B3BCC,0x10B3BD2),(0x1FBD98C,0x1FBDCEC))
    seen=[]
    def setup(x):
        x.put(s+0x14,packi(0,n,len(blob)//52))
        x.put(s+0x60,packi(enabled,o+16))
        x.put(o,bytes([0xA5])*16+packi(key)+GRD)
    got,_=v.run(blob,entry=0x101EC02,stop_at=0x101ECF2,allowed=(0x101EC02,0x101ECF0),
                abi=dict(r11=q,r12=o,r13=0),setup=setup,allowed_extra=alt,
                output_size=20+len(GRD),budget=len(records)*24+350,
                watch=((n,n+len(blob),"native ordered range buffer"),),observer=seen.append)
    need(w32(got,0)==want and got[4:16]==bytes([0xA5])*12 and w32(got,16)==key
         and got[-len(GRD):]==GRD,"stock selected range class differs from bounds oracle")
    loaded=[r for r in seen if r["kind"]=="READ" and r["pc"]=="0x0101EC48"]
    if numeric:
        first=numeric[0][0]
        need(loaded[-1]["addr"]==n+52*ix+16+first*8,"actual interpolation interval side drift")
    else:
        need(len(loaded)==2,"missing bounded no-range scans")
    other=next(((a,b) for side,a,b in numeric if side==matching_side),None)
    return want,dict(enabled_scalar=bool(enabled),stock_steps=v.steps,stock_range_class=want,
                matched_parity_side=matching_side,native_first_numeric_interval_side=numeric[0][0] if numeric else None,
                class_if_parity_matched_interval_was_used=bin_value(*other,q) if other else None,
                stock_interval_reads=len(loaded))


def geometry(m,page,ordinal,cls):
    na,_,F,reader=m
    need(2<=cls<=6,"endpoint-only selector not in local interpolation experiment")
    g=reader.read(page)
    row=g["edges"][ordinal]
    flags,length=row["flags"],row["length_word"]
    need(0<length and all(not f for f,_ in row["ends"]),"address shape needs a confirmed local edge")
    start,stop=(g["coordinates"][n] for _,n in row["ends"])
    need(start!=stop,"coincident route endpoints outside independent identity check")
    oracle=[start]
    if flags&0x8000:
        sec=g["sections"][10]
        count=g["index"][10][1]
        need(ordinal<count,"original S10 record not dense")
        low,hi=struct.unpack_from("<HH",sec,2*ordinal)
        need(low>=2*(count+1) and 0<hi-low<=len(sec) and hi<=len(sec) and (hi-low)%4==0,
             "wrong original S10 extent")
        x,y=start
        for dx,dy in struct.iter_unpack("<hh",sec[low:hi]):
            x+=dx; y+=dy; oracle.append((x,y))
    oracle.append(stop)
    norm=F["norm"](page)
    line,steps=F["vertices"](norm,ordinal,len(oracle))
    need(F["points"](line)==oracle,"native full shape differs from independent S0/S5/S10 geometry")
    _,vm=F["run"](b"",0xffee0c,0xffee64,dict(r4=cls),0,stop=0xffee66,
                   setup=lambda v:v.put(F["STACK"]+0x28,packi(length)))
    offset=vm.regs()["r4"]
    need(offset==(cls-1)*length//6,"native offset differs from recorded S5 length")
    ls=F["chords"](line)
    j,_,prior,pair,choose_steps=F["choose"](line,ls,offset,False)
    point,stock_xy_steps=F["native_wrapper_tail"](pair,prior,offset)
    loc=offset-prior
    ratio=f32(f32(loc)/f32(max(ls[j],loc)))
    want=tuple(int(f32(f32(a)+f32(f32(b-a)*ratio))+.5) for a,b in zip(*F["points"](pair)))
    need(F["points"](point)==[want],"native projected location differs from independent float32 oracle")
    return row,point,dict(geometry_sha256=digest(line),stock_shape_steps=steps,
                          interior_vertices=len(oracle)-2,stored_length_word=length,
                          native_chord_steps=choose_steps,chosen_chord_ordinal=j,
                          accumulated_offset_word=offset,local_offset_word=loc,stock_position_steps=stock_xy_steps)


def run_addresses(repo,modules,original):
    iso,inputs,body=read_original(repo,original)
    init=load(repo/TREE/STREET_CHAIN,STREET_CHAIN_PIN)
    _,m=init.lab(repo,modules)
    na,_,F,_=m
    j,native,*_=turn_runtime(repo,modules)
    originals=inputs["MP0"]
    misses={}
    for key,city,can,road in (
        ("unqualified_Emmen",b"EMMEN",b"EMMEN",b"MARKTPLEIN"),
        ("unique_prefix_not_full_Emmen_street",b"EMMEN(NL,DRENTHE)",b"EMMEN",b"MARKT"),
        ("wrong_city_label",b"DELFT",b"DELFT",b"MARKTPLEIN"),
    ):
        result,why=resolve(body,city,can,road)
        need(result is None and why,"original name negative unexpectedly resolved")
        misses[key]=why
    footprint,checked=owner_footprints(na,originals,{case[-3] for case in CONTROLS})
    results=[]
    for name,city,canonical,road,owner,q,sect in CONTROLS:
        chosen,_=resolve(body,city,canonical,road)
        need(chosen is not None and chosen[0]==owner,"wrong original city/street/RD identity: "+name)
        _,rd,chain=chosen
        order,spatial=traverse(m,originals,rd)
        blob,oracle,collection=collect(m,originals,order,owner,footprint[owner])
        result,selection=candidate_choice(m,blob,oracle,q)
        none,not_number=candidate_choice(m,blob,oracle,999998)
        need(result is not None and none is None,"expected exact and near-high negative not separated: "+name)
        i,key,side=result
        p,ord_=divmod(key,4096)
        earlier_control=None
        if name=="query_matches_second_parcel_only":
            owning=tuple(k for k in order if any(k==s for s,_ in footprint[owner]))
            need(owning==(578,1158) and p==1158,"actual native order missed the later address parcel")
            earlier={key:row for key,row in oracle.items() if key>>12==owning[0]}
            early_result,early_negative=candidate_choice(m,blob[:52*len(earlier)],earlier,q)
            need(earlier and early_result is None,"earlier original candidate chunk was not a negative")
            earlier_control={"earlier_full_native_parcel":owning[0],"later_match_parcel":p,
                             "earlier_parcel_has_wire_rows":True,
                             "earlier_parcel_native_number_choice":early_negative}
        need(oracle[key][2][side]==sect,"actual chosen numeric section not the control")
        cls,used=quantizer(m,blob,oracle,result,q,True)
        _,center=quantizer(m,blob,oracle,result,q,False)
        page=na.parcel(originals,p)
        row,point,shape=geometry(m,page,ord_,cls)
        slot=F["slot"](point,0)
        handoff=init.getlocation_consumes_real_slot(F,slot["exact_12_byte_write_sha256"])
        s4,edges=j.wire_rows(page)
        control={}
        heads=dict(j.heads(s4,edges))
        for local_side,(foreign,n) in enumerate(row["ends"]):
            need(not foreign and n in heads,"typed local address edge has no S4 head")
            anchors=[idx for idx,(e,side) in enumerate(heads[n]) if e==ord_ and side==local_side]
            need(len(anchors)==1,"address S5 missing or repeated at local route anchor")
            control[(p,n)] = (page, heads[n], {"from_native_address_key_test_anchor":anchors[0]})
        junctions,counts=execute_groups(j,native,control)
        results.append(dict(control=name,owner_RD=owner,original_compact_names=chain,
            original_spatial_traversal=spatial,original_owned_wire_rows=sum(footprint[owner].values()),
            original_owned_parcels=len(set(p for p,s in footprint[owner])),
            collected_native_candidates=len(oracle),collected_native_sha256=digest(blob),
            collection_counts=collection,native_number_choice=selection,native_number_negative=not_number,
            exact_must_continue_into_later_parcel=earlier_control,
            selected_key=f"0x{key:08x}",selected_numeric_section=f"S{sect}",
            native_interpolation_enabled=used,native_interpolation_disabled=center,
            native_edge_geometry_and_position=shape,stock_caller_position_handoff=handoff,
            local_endpoint_controls=junctions, route_filter_component_counts=counts))
    by={c["control"]:c for c in results}
    veg=by["opposed_parity_selector"]["native_interpolation_enabled"]
    need(veg["matched_parity_side"]==1 and veg["native_first_numeric_interval_side"]==0 and
         veg["stock_range_class"]==5 and veg["class_if_parity_matched_interval_was_used"]==4,
         "original asymmetric parity/interval case did not discriminate")
    need(by["qualified_Emmen_curve"]["native_edge_geometry_and_position"]["interior_vertices"]>0
         and by["wide_S9_curve"]["native_edge_geometry_and_position"]["interior_vertices"]>0 and
         len({r["selected_key"] for r in results})==len(results),"real curves or separate physical identities lost")
    return {"schema":"omega-absolute-010-original-address-position-arm-chain-v1","base_commit":BASE,
            "source_original_iso_sha256":iso,"physical_inputs_sha256":ORIGINAL,
            "logical_inputs_sha256":{k:digest(data) for k,data in inputs.items() if k!="MP0"},
            "immutable_helper_pins":{"ZIP1":ZIP1_PIN,"ISO_readonly":METADATA_PIN,"component_leaves":STREET_CHAIN_PIN},
            "owner_footprint_full_original_parcel_count":checked,
            "original_name_negatives":misses,"original_positive_full_chains":results,
            "scope":"exact host name resolution → unchanged stock spatial/candidate/position/adjacency "
                "cuts, authentic data only; independently anchored ABI cuts, no active API/provider",
            "position_not_live_colocation":True,"native_route":False,"release":"BLOCKER 001 / NO_GO"}


def main():
    import pypcode
    if sys.flags.optimize or sys.version_info[:2]!=(3,12) or pypcode.__version__!="3.3.3":
        raise SystemExit("Use Python 3.12 with PyPcode 3.3.3 without -O")
    p=ArgumentParser(description=__doc__)
    for name in ("repo","decoded","modules","original"):
        p.add_argument("--"+name,required=True,type=Path)
    a=p.parse_args()
    need(filehash(a.decoded/"addressed_image.bin")==IMG,"wrong exact addressed ROM image")
    print(json.dumps(run_addresses(a.repo,a.modules,a.original),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
