#!/usr/bin/env python3
"""Encode explicitly attested fictional IOF + IL logical bodies, no OEM header.

This component encodes supplied directional municipal corner decisions. It
does not derive crossing inclusion, implicit-mode hints, legal turns or
edition compatibility from geometry; no installable resource is assembled.
"""
from __future__ import annotations

import argparse
from collections import Counter
import importlib.util
import math
from pathlib import Path
import re
import struct
import subprocess
import sys

import s8_evidence_014 as s

FIXTURE_SHA="df247252bac83eaec7c1edb282d21b7dc9d3e52ec0e18e1369c4f6aab669bdca"
PROVIDER="CORNERS-014.fixture.json"
LOGICAL_HEADER_EXTENT=94
MF3=s.TREE/"map_factory_003"
MF3_PINS=(
    ("mf3_intersection_witness","e2a946658c2e0fae317001f8f134dc3fb1be80282499cfd2415fadbc1be4abcb"),
    ("mf3_original_il_unique","ddccf68de8cccc3d66981b17f51e85710534bf0cb5342682bd4132b58817e51c"),
    ("mf3_il_native_controls","d5cb9b3d71e0c24792e350df5f52cfab3a33981d513cb81a3de2f0c215a0bb6d"),
)
need=s.need


def fixture():
    raw=s.bounded(s.HERE/PROVIDER)
    need(s.sha(raw)==FIXTURE_SHA,"wrong authored fictional corner document")
    return s.parse(raw)


def local_pages(doc,author,layout):
    pages,known={},{}

    def measure(a,b):
        rad=math.pi/18_000_000
        return math.floor(math.hypot((b[0]-a[0])*math.cos((a[1]+b[1])//2*rad)*6378137,
                                      (b[1]-a[1])*6356752.3)*rad*3937/1200+.5)
    for j in doc["junctions"]:
        p,n=j["parcel"],j["id"]
        need(type(p)is int and 0<=p<2**16 and p not in pages and n not in known
             and len(j["delta"])==4 and set(j["reverse"])<=set(range(4)), "invalid fictional S4 plan")
        c=s.point(j["node"])
        outer=[s.point([c[0]+dx,c[1]+dy]) for dx,dy in j["delta"]]
        xy=sorted([c,*outer])
        need(len(set(xy))==5 and all(sum(v!=w for v,w in zip(c,a))==1 for a in outer),
             "fictional S4 arms need distinct axis-aligned endpoints")
        center=xy.index(c)
        specs=[]
        for rd,a in enumerate(outer):
            pair=(center,xy.index(a))
            if rd in j["reverse"]:
                pair=pair[::-1]
            specs.append((*pair,measure(c,a),rd,(3,3),rd not in j["reverse"]))
        page=author.provider_page(xy,specs)
        need(not any(layout.Parcel.read(page).sections[k] for k in (8,9,10)), "address/curve contamination")
        pages[p]=page
        known[n]=p<<12|center
    need(len(known)==2,"fault-controlled specimen needs two eligible heads")
    return pages,known


def supports(pages,key):
    """Independently recover the RD participants of the *declared* physical S4."""
    p,h=divmod(key,4096)
    need(p in pages,"S4 points to the wrong physical parcel")
    raw=pages[p]
    at,num=struct.unpack_from("<HH",raw,16)
    s5,n5=struct.unpack_from("<HH",raw,20)
    s7,n7=struct.unpack_from("<HH",raw,28)
    need(h<num and s5-at==10*num,"S4 does not exist")
    prefix,_,*refs=struct.unpack_from("<BB4H",raw,at+10*h)
    deg=prefix&15
    need(1<=deg<=4,"not a local head in proven dialect")
    owner={}
    for k in range(n7):
        edge,tag,rd=struct.unpack_from("<HBI",raw,s7+7*k)
        need(not tag and edge not in owner,"unsupported or ambiguous local named incidence")
        owner[edge]=rd
    typed=set()
    for idx,k in enumerate(refs[:deg]):
        need(k<n5 and k in owner,"dangling S4 arm")
        flags,a,b,w=struct.unpack_from("<H4xHHI",raw,s5+14*k)
        side=(prefix>>(4+idx))&1
        need(not flags&0xB000 and w>=4 and a!=b and (a,b)[side]==h,"S4 arm contradicts typed S5")
        typed.add(owner[k])
    return typed


def labels(doc):
    out={}
    for r in doc["roads"]:
        rd,name,kind=(r[k] for k in ("rd","stem","suffix"))
        need(type(rd)is int and rd==len(out) and type(name)is str and type(kind)is str and
             re.fullmatch("[A-Z0-9 ]{1,64}",name) and re.fullmatch("[A-Z0-9 ]{0,20}",kind),
             "outside established fictional RD/TYP label alphabet")
        out[rd]=(name+" "+kind if kind else name).encode("ascii")[:45]
    need(len(out)==4,"missing fictional owner domain")
    return out


def compile_bodies(doc,pages,known):
    """Return only explicit little-endian bodies. File header remains absent."""
    need(doc["scope"]==s.SCOPE and doc["schema"]=="omega014-fictional-corners-v1",
         "only fixed fictional corner authoring is approved")
    name=labels(doc)
    observations={}
    for proof,city,owner,target,hub,parcel,head in doc["municipal_observations"]:
        need(proof not in observations and city==doc["city"] and hub in known and
             type(head)is int and type(parcel)is int and 0<=head<4096 and
             known[hub]==parcel*4096+head, "corner proof does not identify a physical head")
        observations[proof]=(owner,target,known[hub])
    used=set()
    ordered={}
    io,il=bytearray(),bytearray()
    for row in doc["decisions"]:
        owner,seq=row["owner"],row["targets"]
        need(type(owner)is int and owner==len(ordered) and owner in name and 2<=len(seq)<96,
             "incomplete explicit domain; implicit fallback prohibited")
        ordered[owner]=[]
        io.extend(struct.pack("<IH",LOGICAL_HEADER_EXTENT+len(il),len(seq)))
        seen=set()
        for target,hub,proof,opaque in seq:
            need(type(target)is int and target in name and target!=owner and target not in seen and hub in known,
                 "duplicated or invalid explicit directed target")
            key=known[hub]
            need(proof not in used and observations.get(proof)==(owner,target,key),"no exact directional municipal attestation")
            need({owner,target}<=supports(pages,key),"typed S4 arms do not support declared pair")
            need(opaque=="000000","unproved opaque bytes are not imputed")
            seen.add(target)
            used.add(proof)
            ordered[owner].append((target,key,name[target]))
            il.extend(struct.pack("<II",target,key)+bytes.fromhex(opaque)+name[target]+b"\0")
    need(len(ordered)==len(name) and used==observations.keys(),"incomplete owner or directional evidence domain")
    return bytes(io),bytes(il),ordered


def read_bodies(io,il,extent):
    """Separate order/stride reader; does not invoke the body generator."""
    need(len(io)==6*extent,"wrong IOF explicit owner cardinality")
    index=0
    decoded={}
    for owner in range(extent):
        row=io[6*owner:6*(owner+1)]
        n,q=int.from_bytes(row[4:],"little"),int.from_bytes(row[:4],"little")
        need(2<=n<96 and q-LOGICAL_HEADER_EXTENT==index,"bad logical IL pointer or implicit mode")
        got=[]
        for _ in range(n):
            limit=min(index+57,len(il))
            end=il.find(b"\0",index+11,limit)
            need(end>index+11 and il[index+8:index+11]==bytes(3),"IL name or metadata outside approved control")
            t=int.from_bytes(il[index:index+4],"little")
            k=int.from_bytes(il[index+4:index+8],"little")
            need(t<extent and t!=owner and all(t!=i for i,_,_ in got),"invalid IL target")
            got.append((t,k,il[index+11:end]))
            index=end+1
        decoded[owner]=got
    need(index==len(il),"unobserved trailing logical body bytes")
    return decoded


def native(repo,modules,io,il,reference):
    helpers={}
    for n,expected in MF3_PINS:
        file=repo/MF3/(n+".py")
        raw=s.bounded(file)
        need(s.sha(raw)==expected,"wrong frozen MF003 pure-reader helper")
        mod=importlib.util.module_from_spec(importlib.util.spec_from_file_location(n,file))
        sys.modules[n]=mod
        exec(compile(raw,str(file),"exec"),vars(mod))
        helpers[n]=mod
    make,m=helpers["mf3_il_native_controls"].build_vm(repo/s.TREE/"one_road/s4_field_291.py",modules)
    charges=Counter()
    for owner,seq in sorted(reference.items()):
        raw=io[6*owner:6*(owner+1)]
        v=make()
        x,_=v.run(raw,entry=0x1001978,abi={"r4":m.NODE,"r5":m.OUT},
                   allowed=(0x1001978,0x1001a56),
                   allowed_extra=((0xff87d8,0xff87de),(0x1fa1000,0x1fe05d8)),budget=600,output_size=12)
        mode,n,ptr=struct.unpack("<III",x)
        need((mode,n,ptr)==(0,len(seq),int.from_bytes(raw[:4],"little")),
             "stock explicit IOF projection disagrees")
        charges["explicit_IOF_owners"]+=1
        i=ptr-LOGICAL_HEADER_EXTENT
        for t,k,label in seq:
            v=make()
            x,_=v.run(il[i:i+60],entry=0x1002420,abi={"r4":m.OUT,"r5":m.NODE},
                      allowed=(0x1002404,0x10024dc),allowed_extra=(
                       (0xff8868,0xff886e),(0x101f670,0x101f6b8),
                       (0x1fcd0a4,0x1fcd102),(0x1fcd170,0x1fcd1a4)),budget=1500,output_size=60)
            advance=v.regs()["r0"]
            need(advance==12+len(label) and int.from_bytes(x[:4],"little")==t and
                 int.from_bytes(x[56:60],"little")==k and x[7:8+len(label)]==label+b"\0",
                 "stock cursor, target, S4 or label differs")
            i+=advance
            charges["IL_rows"]+=1
            charges["IL_clipped_45_byte_labels"]+=len(label)==45
    return dict(state="executed_detached_unchanged_stock",**charges)


def execute(repo,modules,fixture_doc=None):
    doc=fixture() if fixture_doc is None else fixture_doc
    author,layout=s.frozen(repo)
    pages,known=local_pages(doc,author,layout)
    io,il,reviewed=compile_bodies(doc,pages,known)
    read=read_bodies(io,il,len(reviewed))
    need(read==reviewed,"independent IOF/IL bytes disagree with direction, head or label order")
    b={(o,t):k for o,rs in read.items() for t,k,_ in rs}
    need((2,0) not in b and (0,2) in b and b[0,1]!=b[1,0],
         "fixture does not discriminate symmetry and same-head shortcuts")
    need({0,2}<=supports(pages,known["station"]),"wrong-head negative does not select a physical alternate")
    n=native(repo,modules,io,il,read) if modules else dict(state="not_executed")
    artifacts={"IOF.EXPLICIT.body":io,"IL.DIRECTED.body":il}
    report=s.pretty(dict(schema="omega014-explicit-directed-corners-v1",scope=s.SCOPE,
        base=s.BASE,fixture_sha256=FIXTURE_SHA,files={k:s.sha(v) for k,v in artifacts.items()},
        exact_physical_heads=known,baseline_graph_sha256=s.sha(s.pretty([[p,s.sha(raw)] for p,raw in pages.items()])),
        independently_decoded_lists={str(i):[[t,k,lab.decode("ascii")] for t,k,lab in rows] for i,rows in read.items()},
        asymmetry_controls=dict(one_direction_only=[0,2],same_pair_different_heads=[0,1]),
        outputs_are_bodies_without_OEM_header=True,automatic_selection=False,implicit_mode=False,
        real_resources_emitted=0,accepted_gates=[],iso_created=False,live_provider=False,native=n))
    return author,artifacts,report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",required=True,type=Path)
    p.add_argument("--modules",type=Path)
    p.add_argument("--out",required=True,type=Path)
    a=p.parse_args()
    try:
        s.exact_base(a.repo)
        author,art,report=execute(a.repo,a.modules)
        need(a.out.name.endswith(".NON_DRIVABLE.corners") and a.out.parent.is_dir() and not a.out.exists()
             and not a.out.is_symlink(),"require fresh .NON_DRIVABLE.corners output")
        # No placeholder common 84-byte header, no compressed file and no mount.
        a.out.mkdir(mode=0o700)
        try:
            for k,x in {**art,"RECEIPT.json":report}.items():
                with (a.out/k).open("xb") as f: f.write(x)
            need(all((a.out/k).read_bytes()==x for k,x in art.items()),"private body readback mismatch")
        except BaseException:
            for k in (*art,"RECEIPT.json"):
                (a.out/k).unlink(missing_ok=True)
            a.out.rmdir()
            raise
    except (ValueError,OSError,subprocess.SubprocessError) as e:
        p.exit(2,f"refused: {e}\n")
    sys.stdout.buffer.write(report)


if __name__=="__main__":
    main()
