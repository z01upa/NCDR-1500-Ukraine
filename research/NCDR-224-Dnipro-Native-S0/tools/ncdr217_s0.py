#!/usr/bin/env python3
"""NCDR-217: bounded index-model audit. No MP0 serialization or write."""
import argparse
from bisect import bisect_left
from collections import Counter,defaultdict
from pathlib import Path
import json
import hashlib
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.first_street_gate import digest, EUZ
from tools.s4_field_291 import VM, NODE, ARGS, decode, extract

BID=1770


def u16(value):
    if not isinstance(value,int) or not 0<=value<=65535:
        raise ValueError("u16 index overflow")
    return value


def read_index(data,offset,width=2):
    if width!=2 or offset<0 or offset+width>len(data):
        raise ValueError("wrong width or truncated index")
    return int.from_bytes(data[offset:offset+width],"little")


def coord_reader(data,total,unsigned_x):
    out=[]; p=0; runs=[]
    while p<len(data):
        off=p; d,x,y=struct.unpack_from("<Hii",data,p);p+=10
        if len(out)+d+1>total or p+4*d>len(data):
            raise ValueError("coordinate run escapes table")
        runs.append(dict(byte_offset=off,first=len(out),points=d+1))
        out.append((x,y))
        for _ in range(d):
            dx,dy=struct.unpack_from("<Hh" if unsigned_x else "<hh",data,p);p+=4
            x+=dx;y+=dy
            out.append((x,y))
    if len(out)!=total:
        raise ValueError("coordinate count mismatch")
    return out,runs


def coordinates_payload(coords):
    # Applies only to temporary S0 decoder inputs; not a full format writer.
    if not coords:raise ValueError("empty")
    n=u16(len(coords)-1)
    out=bytearray(struct.pack("<Hii",n,*coords[0]))
    for (x,y),(a,b) in zip(coords,coords[1:]):
        out.extend(struct.pack("<Hh",u16(a-x),b-y))
    return bytes(out)


def sort_validate(coords):
    bad=[i for i in range(1,len(coords)) if coords[i-1][0]>coords[i][0]]
    if bad:raise ValueError(f"nonmonotone X at {bad[0]}")


def remap_validate(old,new,map_ids,insertion):
    if not 0<=insertion<len(new) or len(old)+1!=len(new) or len(map_ids)!=len(old):
        raise ValueError("cardinality")
    for n,(before,after) in enumerate(zip(old,map_ids)):
        u16(after)
        expected=n if n<insertion else n+1
        if after!=expected or new[after]!=before:
            raise ValueError(f"off-by-one or lost coordinate at {n}")


def link_validate(entries,map_ids):
    for ref in entries:
        old,new=ref["old"],ref["new"]
        if old not in range(len(map_ids)) or new!=map_ids[old]:
            raise ValueError("unupdated or incorrect dependent reference")
        u16(new)


def indexes(raw,starts,counts,mapping):
    refs=[]
    for rid,(idx,tag) in enumerate(struct.iter_unpack("<HB",raw[starts[1]:starts[2]])):
        refs.append(dict(section="S1",record=rid,raw_offset=starts[1]+rid*3,old=idx,tag=tag,new=mapping[idx]))
    secondary=[]
    for eid,row in enumerate(struct.iter_unpack("<5HI",raw[starts[5]:starts[6]])):
        for j,mask in ((3,0x1000),(4,0x2000)):
            idx=row[j]
            d=dict(section="S5",record=eid,side="A" if j==3 else "B",raw_offset=starts[5]+eid*14+(6 if j==3 else 8),old=idx)
            if row[0]&mask:
                secondary.append(dict(d,domain="S2",new=idx))
            else:
                refs.append(dict(d,new=mapping[idx]))
    if len([x for x in refs if x["section"]=="S1"])!=counts[1] or len(refs)+len(secondary)!=counts[1]+2*counts[5]:
        raise ValueError("incomplete side accounting")
    return refs,secondary


def phase_unpack(rom,data,coords):
    vm=VM(rom)
    ram,_=vm.run(data,entry=0x0304D6F0,allowed=(0x0304D6F0,0x0304D7E2),
        abi={"r5":len(coords),"r6":NODE},output_size=12*len(coords),budget=50000)
    result=[(x,y) for x,y,z in struct.iter_unpack("<iiI",ram)]
    if result!=coords:
        raise ValueError("OEM coordinate interpretation mismatch")
    return dict(scope="HOST_PERTURBATION; only the OEM direct coordinate decoder, not downstream lookup",
                entry="0x0304D6F0",positions=len(result),steps=vm.steps,ram_sha256=hashlib.sha256(ram).hexdigest()),ram


def audit_reference_coverage(raw,s,c,entries,secondary):
    known={(r["section"],r["raw_offset"]):r for r in entries+secondary}
    if len(known)!=len(entries)+len(secondary) or len(known)!=c[1]+2*c[5]:
        raise ValueError("missing or repeated dependence")
    for i in range(c[1]):
        off=s[1]+3*i
        if known.get(("S1",off),{}).get("old")!=read_index(raw,off):
            raise ValueError("missing S1 address")
    for i in range(c[5]):
        r=s[5]+14*i
        flags=read_index(raw,r)
        for d,f in ((6,0x1000),(8,0x2000)):
            q=known.get(("S5",r+d),{})
            if q.get("old")!=read_index(raw,r+d) or bool(flags&f)!=(q.get("domain")=="S2"):
                raise ValueError("S5 ordinal/domain disagrees with independent direct read")


def permit_write(status):
    return status=="ONE_STREET_PATCH_READY"

def find_external(source,coords,rids,history_links,local_raw,local_s,local_c):
    # A pinned prior index narrows candidates; independently reread only its referenced blocks.
    indexed=json.loads(history_links.read_text())
    examined={}
    hits=[]
    local_s2=coord_reader(local_raw[local_s[2]:local_s[3]],local_c[2],False)[0]
    def signature(record,primary,secondary):
        f,attrs,opaque,a,b,length=record
        xy=((secondary if f&0x1000 else primary)[a],(secondary if f&0x2000 else primary)[b])
        return tuple(sorted(xy)),f&~0x3000,attrs,opaque,length
    for link in indexed:
        a,b=link["source"],link["target"]
        if b[0]!=BID or b[-1] not in rids:
            continue
        if a[0] not in examined:
            rr=mp0.raw_block(source,a[0]); ss,cc=zip(*struct.iter_unpack("<HH",rr[:44]))
            examined[a[0]]=(rr,ss,cc,coord_reader(rr[ss[2]:ss[3]],cc[2],False)[0],
                             coord_reader(rr[ss[0]:ss[1]],cc[0],True)[0])
        rr,ss,cc,back,primary=examined[a[0]]
        e=struct.unpack_from("<5HI",rr,ss[5]+a[1]*14)
        j=3 if a[2]=="A" else 4
        if not e[0]&(0x1000<<(j-3)) or e[j]!=a[-1] or back[e[j]]!=coords[b[-1]]:
            raise ValueError("historical remote link not reproduced")
        le=struct.unpack_from("<5HI",local_raw,local_s[5]+b[1]*14)
        if signature(e,primary,back)!=signature(le,coords,local_s2):
            raise ValueError("remote edge copy signature mismatch")
        hits.append(dict(remote_block=a[0],remote_edge=a[1],remote_side=a[2],remote_s2_id=e[j],
                         local_edge=b[1],local_primary=b[-1],matching_coordinate=list(back[e[j]]),
                         paired_edge_signature_verified=True,
                         encoded_remote_primary_index=False))
    return hits,sorted(examined)


def spatial_search(rom,coords,tags,query):
    vm=VM(rom); table=0x16000000
    packed=b"".join(struct.pack("<iiH2x",*xy,tags.get(i,0)) for i,xy in enumerate(coords))
    wanted=struct.pack("<iiH2x",*query)
    def setup(machine):
        machine.put(table,packed)
        machine.put(ARGS,b"\xff"*4)
    vm.run(wanted,entry=0x03019CE4,allowed=(0x03019CE4,0x03019D98),
           abi={"r4":len(coords),"r5":12,"r6":table,"r7":NODE},setup=setup,budget=2000)
    ret=vm.regs()["r0"]
    idx=int.from_bytes(bytes(vm.mem[ARGS+i] for i in range(4)),"little")
    if ret not in (0,1) or (ret==1 and idx>=len(coords)) or (ret==0 and idx!=0xffffffff):
        raise ValueError("unexpected OEM search result")
    return {"found":bool(ret),"physical_index":idx if ret else None,"steps":vm.steps}


def independent_binary(coords,tags,key):
    lo,hi=0,len(coords)-1
    while lo<=hi:
        i=(lo+hi)//2
        here=(*coords[i],tags.get(i,0))
        if here<key:lo=i+1
        elif here>key:hi=i-1
        else:
            if i>0 and (*coords[i-1],tags.get(i-1,0))==key:i-=1
            return i
    return None


def search_controls(rom,raw,s,coords,ordered,terminal):
    # Call-site 0x03019988–90 ties search count/stride/base to loaded S0.
    locations=(0x03019988,0x0301998a,0x0301998c,0x03019990,0x03019d18,0x03019d22,0x03019d24)
    slot=ordered.index(terminal)
    tags=dict(struct.iter_unpack("<HB",raw[s[1]:s[2]]))
    remapped={i+(i>=slot):tag for i,tag in tags.items()}
    cases={}
    for label,coordinates,hints in (("original",coords,tags),("A_sorted",ordered,remapped),
                                   ("B_appended",coords+[terminal],tags)):
        cases[label]={}
        for title,query in (("new_terminal",(*terminal,0)),("existing_join_189",(*coords[189],tags.get(189,0))),
                            ("existing_tagged",(*coords[235],tags[235]))):
            actual=spatial_search(rom,coordinates,hints,query)
            expect=independent_binary(coordinates,hints,query)
            if actual["physical_index"]!=expect:
                raise ValueError("independent binary lookup disagrees with OEM")
            cases[label][title]=dict(actual,independent_prediction=expect,query=list(query))
    if cases["original"]["new_terminal"]["found"] or not cases["A_sorted"]["new_terminal"]["found"] or cases["B_appended"]["new_terminal"]["found"]:
        raise ValueError("unexpected terminal search outcomes")
    return dict(mode="HOST_PERTURBATION; spatial coordinate lookup only, not address search or route",
                entry="0x03019CE4",callsite="loads S0 count context+0x20, stride 12, base context+0x1c",
                pins=[(hex(a),rom[a-0x02FD1000:a-0x02FD1000+2].hex()) for a in locations],
                cases=cases)


def check_receipts(rom,raw,s,c,coords,sorted_coords,terminal):
    oem0,ram=phase_unpack(rom,raw[s[0]:s[1]],coords)
    vm=VM(rom)
    src=raw[s[1]:s[2]]
    tagged,_=vm.run(src,entry=0x0304D7E4,allowed=(0x0304D7E4,0x0304D844),
        abi={"r5":c[1],"r6":NODE},setup=lambda v:v.put(0x11000000,ram),
        output_size=len(ram),budget=1500)
    expected=bytearray(ram)
    for idx,flag in struct.iter_unpack("<HB",src):
        struct.pack_into("<H",expected,12*idx+8,flag)
    if tagged!=expected:
        raise ValueError("OEM S1 tag index formula did not match")
    oem1=dict(entry="0x0304D7E4",opcode_proof=[
        {"pc":hex(addr),"raw":rom[addr-0x02FD1000:addr-0x02FD1000+2].hex()}
        for addr in (0x0304D826,0x0304D830,0x0304D832,0x0304D834,0x0304D838)],
        verified_rows=c[1],steps=vm.steps,formula="u16(index) * 12 + 8; zero-extended tag stored as u16")
    oa,_=phase_unpack(rom,coordinates_payload(sorted_coords),sorted_coords)
    stable=coords+[terminal]
    payload=raw[s[0]:s[1]]+struct.pack("<Hii",0,*terminal)
    independent,_=coord_reader(payload,len(stable),True)
    if independent!=stable:raise ValueError("appended single-point run was not independently reproduced")
    ob,_=phase_unpack(rom,payload,stable)
    return dict(original=oem0,original_s1=oem1,A_sorted=oa,B_appended_run=ob,search=search_controls(rom,raw,s,coords,sorted_coords,terminal))


def run(source,module,old_plan,links,out):
    if digest(source)!=EUZ:
        raise ValueError("unexpected EUZ")
    raw=mp0.raw_block(source,BID)
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    coords,runs=coord_reader(raw[s[0]:s[1]],c[0],True)
    end=tuple(json.loads(old_plan.read_text())["geometry"]["terminal_coordinate"])
    if end in coords:raise ValueError("terminal already exists")
    sort_validate(coords)
    k=bisect_left([x for x,y in coords],end[0])
    mapping=[i+(i>=k) for i in range(len(coords))]
    ordered=coords[:k]+[end]+coords[k:]
    sort_validate(ordered)
    remap_validate(coords,ordered,mapping,k)
    head,edges=decode(raw)
    if not all(x["oracle_match"] for x in head.values()):
        raise ValueError("baseline topology invalid")
    if k not in head:
        raise ValueError("insertion splits S4 continuation")
    remap_refs,s2=indexes(raw,s,c,mapping)
    link_validate(remap_refs,mapping)
    audit_reference_coverage(raw,s,c,remap_refs,s2)
    per=defaultdict(list)
    for r in remap_refs:per[r["old"]].append(r)
    owner={}
    for i,h in head.items():
        if h["degree"]>=5:owner[i+1]=i
    remote,neighbors=find_external(source,coords,set(range(k,len(coords))),links,raw,s,c)
    remote_by_primary=defaultdict(list)
    for r in remote:remote_by_primary[r["local_primary"]].append(r)
    shifted=[dict(old=i,new=mapping[i],coord=coords[i],s4_role="head" if i in head else "continuation",
                  s4_owner_old=owner.get(i,i),s4_owner_new=mapping[owner.get(i,i)],
                  s4_active_adjacencies_unchanged_if_s5_ids_stable=head[i]["adj"] if i in head else None,
                  direct_refs=per[i],scoped_remote_coordinate_links=remote_by_primary[i]) for i in range(k,len(coords))]
    if sum(len(x["direct_refs"]) for x in shifted)!=sum(r["old"]!=r["new"] for r in remap_refs):
        raise ValueError("shift set omits dependent references")
    unknown=["sections S6–S9 and external RT/FEA/spatial consumers not closed; edge-key evidence is not a ref census",
             "S4 +4 safety outside bounded builder not established",
             "one OEM binary lookup verified; other downstream searches and ordering requirements not closed",
             "outer block capacity, section repacking and routing sidecars not approved"]
    oem=check_receipts(extract(module),raw,s,c,coords,ordered,end)
    stable=coords+[end]
    try:sort_validate(stable)
    except ValueError as e: stable_sort=str(e)
    else:raise ValueError("stable option unexpectedly preserved global X")
    out.mkdir(exist_ok=True)
    def emit(name,data):
        with (out/name).open("x",encoding="utf-8") as f:json.dump(data,f,indent=2);f.write("\n")
    emit("S0_INDEX_REMAP.json",dict(status="S0_REMAP_MODEL_VERIFIED",target=end,
         original_s0_runs=runs,insertion=k,total_old=len(coords),shifted=len(shifted),
         full_mapping=mapping,shifted_records=shifted,read_only=True))
    emit("S0_CROSS_REFERENCE_AUDIT.json",dict(status="PARTIAL_KNOWN_STRUCTURES_ONLY",
         changed_counts=dict(Counter(x["section"] for x in remap_refs if x["old"]!=x["new"])),
         all_direct_refs=remap_refs,local_secondary_refs_excluded=s2,
         scoped_remote_matching_links=remote,scoped_neighbor_blocks_verified=neighbors,
         prior_remote_index_sha256=digest(links),
         cross_scope="Only candidates from prior exact-region topology index, revalidated by current S2/S5 bytes.",
         s4_domain="Physical rows; payload adjacency refs are S5 IDs, not node index values.",
         runtime_s1_index_proof=oem["original_s1"],unknown=unknown))
    emit("PLAN_A_SORTED_INSERTION.json",dict(status="BLOCKED_FOR_WRITE",insert_at=k,
         shifted=len(shifted),observed_original_sort="one nondecreasing X run",
         outline=["insert a coordinate and S4 head before original physical index 189",
                  "retarget S1 tags and primary S5 sides with map; do not renumber S2 ordinal references",
                  "preserve head/continuation ownership; original join moves from 189 to 190",
                  "only then resolve new S5/S8 and cross-file writes"],host_decoder=oem["A_sorted"],
         spatial_lookup=oem["search"],blockers=unknown,mp0_written=False))
    emit("PLAN_B_STABLE_INDEX.json",dict(status="REJECTED_BY_OEM_SPATIAL_LOOKUP_HOST_PERTURBATION",append_at=len(coords),
         method="Add one point in a fresh absolute-anchor run, retain all original ordinals.",
         host_decoder=oem["B_appended_run"],original_oem_control=oem["original"],
         global_sort_violation=stable_sort,
         conclusion="OEM decoder emitted the final coordinate; its OEM binary coordinate search failed to find that terminal. No native scheduler or routing exercised.",
         spatial_lookup=oem["search"],
         blockers=unknown,mp0_written=False))
    if digest(source)!=EUZ:raise ValueError("original changed")


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    for k in ("source","module","old-plan","links","out"):ap.add_argument("--"+k,type=Path,required=True)
    a=ap.parse_args();run(a.source,a.module,a.old_plan,a.links,a.out)
