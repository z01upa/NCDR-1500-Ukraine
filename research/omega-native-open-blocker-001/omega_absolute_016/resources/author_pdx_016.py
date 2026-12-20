#!/usr/bin/env python3
"""Compile a complete *disabled* PDX + CTY experiment from reviewed typed inputs.

No raw donor rows, guessed selectors, OEM identity, live provider, ISO or
installation. Public entry point uses an explicitly fictional control plan.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
from types import SimpleNamespace
import zlib

import pdx_read_016 as read

BASE = "1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880"
TREE = Path("research/omega-native-open-blocker-001")
SCHEMA = "omega016-reviewed-fict-pdx-v1"
GRAPH = "e383f2632da3bf69786953556f298ff09d8fb134a053806a494efd6eb0cb23a6"
ORIGINAL = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
EO = ".NON_DRIVABLE.pdx"
PINS = {
    "corners_resource_015":("omega_absolute_015/resources/corners_resource_015.py",
                             "75a78f446c172d0b2100fab5c3f95381e3978b638ebaa97ac7103a3b93311277"),
    "pdx_native_primary_mf5":("omega_absolute_005/pdx_native_primary_mf5.py",
                             "247081f60e18b15d132df4f529e8d3590e291c73946ebf833fbcd3dfb7960d6f"),
    "pdx_native_region_mf6":("omega_absolute_006/pdx_native_region_mf6.py",
                            "3b6471868d15f5408821c628f6fc02aff98077e485e25152a077c4ef8c80b6ba"),
    "pdx_native_tail_mf6":("omega_absolute_006/pdx_native_tail_mf6.py",
                           "c407c3e815506b0cbb8a97806f55831a3acdcb87328e66b63909d928465624cc"),
}
need = read.need


def sha(data):
    return hashlib.sha256(data).hexdigest()


def jsonbytes(obj):
    return (json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")


def exact(repo):
    head=subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                 timeout=12,text=True).strip()
    need(head==BASE,"require exact 015 checkout")


def load(repo,name):
    spec_path,expect=PINS[name]
    path=repo / TREE / spec_path
    raw=path.read_bytes()
    need(sha(raw)==expect,"frozen native/helper source changed: "+name)
    spec=importlib.util.spec_from_file_location(name,path)
    obj=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=obj
    exec(compile(raw,str(path),"exec"),vars(obj))
    return obj


def pinned_helpers(repo):
    exact(repo)
    co=load(repo,"corners_resource_015")
    s=co.load(repo,"s8_evidence_014")
    cw=co.load(repo,"corners_wire_014")
    pkg=co.load(repo,"pdx_pack_010")
    # Both catalogues share the frozen verified container writer, not the reader.
    pr=pkg.helper(repo,"primary")
    se=pkg.helper(repo,"secondary")
    return co,s,cw,pkg,pr,se


def graph_fixture(repo,co,s,cw):
    doc=co.fixture(cw)
    auth,layout=s.frozen(repo)
    pages,_=cw.local_pages(doc,auth,layout)
    got=sha(jsonbytes([[p,sha(b)] for p,b in pages.items()]))
    need(got==GRAPH and got==co.graph_binding(s,pages),"strict fictional corners graph changed")
    return pages,doc


@dataclass(frozen=True)
class Site:
    ident: str
    title: str
    note: str
    city: int
    rd: int
    xy: tuple[int,int]
    parcel: int
    s5: int


@dataclass(frozen=True)
class Decision:
    site: str
    numeric: int
    opaque2: int
    opaque3: int


@dataclass(frozen=True)
class Category:
    code: int
    name: str
    mode: int
    pitch: tuple[int,int]
    declared: int
    primary: tuple[Decision,...]
    secondary: tuple[Decision,...]


def decide(id_,n,selector_a,selector_b):
    return Decision(id_,n,selector_a,selector_b)


def fixture(edges,doc):
    """Explicit fictitious civic/edge claims and separately reviewed memberships.

    Cohort sizes exist solely to distinguish the 67-row whole-city closure; all
    real classifications remain unknown. No calculation chooses selector words.
    """
    people=("FICTIVE ALPHA","FICTIVE BETA","FICTIVE GAP","FICTIVE GAMMA","FICTIVE UNUSED","FICTIVE DELTA")
    roads=tuple(row["stem"] + ((" "+row["suffix"]) if row["suffix"] else "") for row in doc["roads"])
    # Each cohort's declared POIs are distinct; colocated claims are intentional.
    # These reviewed midpoints are fixed data, not an eager nearest-edge guess.
    anchors=((0,31,0,(5060,60000)),(1,31,1,(5000,60060)),
             (3,47,0,(5766,60500)),(5,47,1,(5700,60566)))
    sizes=(31,35,2,2)
    sites=[]
    for (city,p,k,xy),n in zip(anchors,sizes,strict=True):
        need(edges[p*4096+k][0]==k,"fixture and independent physical labels disagree")
        for j in range(n):
            q=f"ASSAY-{city:02}-{j:02}"
            sites.append(Site(q,q+" CIVIC CHECKPOINT", "JOINT FIXTURE",city,k,xy,p,k))
    extras=(Site("KIOSK-A","KIOSK ALPHA","CIVIC SHELTER",0,2,(4940,60000),31,2),
            Site("KIOSK-B","KIOSK BETA","CIVIC SHELTER",3,2,(5634,60500),47,2),
            Site("KIOSK-C","KIOSK DELTA","CIVIC SHELTER",5,3,(5700,60434),47,3),
            Site("KIOSK-REG","KIOSK REGIONAL","CIVIC SHELTER",3,3,(5700,60445),47,3))
    # Different catalogues can carry differences even for the very same point.
    # The independent plans additionally include a secondary-only occurrence.
    proof1=tuple(decide(f"ASSAY-{city:02}-{j:02}",91,3,1)
                 for (city,_,_,_),n in zip(anchors,sizes,strict=True) for j in range(n))
    mode2=Category(9102,"FICTIVE CIVIC",2,(200,200),70,proof1,
                   (decide("ASSAY-00-00",91,3,2),decide("ASSAY-01-00",91,3,1),
                    decide("ASSAY-03-00",91,3,1),decide("ASSAY-05-00",91,3,1)))
    # Higher cell order is not name order; secondary membership is explicit.
    mode1=Category(9101,"FICTIVE KIOSKS",1,(200,200),3,
                   (decide("KIOSK-A",36,1,1),decide("KIOSK-B",36,1,1),decide("KIOSK-C",36,2,1)),
                   (decide("KIOSK-A",36,1,1),decide("KIOSK-B",36,1,1),
                    decide("KIOSK-REG",36,2,3),decide("KIOSK-C",36,2,1)))
    return people,roads,tuple(sites)+extras,(mode2,mode1),(4800,59800,6200,61000)


def text(val,maxlen=76):
    need(type(val) is str and 0<len(val)<maxlen,"required bounded reviewed text")
    raw=val.encode("ascii")
    need(all(32<=b<=90 for b in raw),"only explicit fictional ASCII test alphabet")
    return raw+b"\0"


def uint(v,bits=32):
    return type(v) is int and 0<=v<1<<bits


def binding(pages):
    return sha(jsonbytes([[k,sha(v)] for k,v in sorted(pages.items())]))


def reviewed(site,edges,people,roads):
    need(type(site) is Site and type(site.xy) is tuple and len(site.xy)==2 and
         all(type(x) is int and -2**31<=x<2**31 for x in site.xy) and
         uint(site.city,16) and site.city<len(people) and uint(site.rd,16) and site.rd<len(roads) and
         uint(site.parcel,16) and site.parcel<65535 and uint(site.s5,12),"incomplete typed civic/road proof")
    key=site.parcel*4096+site.s5
    need(key in edges,"no such physical S5 on declared graph")
    rd,a,b,_=edges[key]
    x,y=site.xy
    need(rd==site.rd and
         (b[0]-a[0])*(y-a[1])==(b[1]-a[1])*(x-a[0]) and
         min(a[0],b[0])<=x<=max(a[0],b[0]) and min(a[1],b[1])<=y<=max(a[1],b[1]),
         "reviewed source cannot justify named physical approach")
    text(site.ident)
    return key


def encode_row(site,claim,edges,people,roads):
    k=reviewed(site,edges,people,roads)
    need(type(claim) is Decision and claim.site==site.ident and uint(claim.numeric) and
         uint(claim.opaque2) and 1<=claim.opaque2<=7 and
         uint(claim.opaque3) and 1<=claim.opaque3<=3,"explicit independent catalogue words required")
    a,b,c,d=(text(z,maxlen=96) for z in (site.title,roads[site.rd],people[site.city],site.note))
    return (a+b+struct.pack(">II",claim.numeric,site.city)+c+d+
            struct.pack(">iiIII",*site.xy,k,claim.opaque2,claim.opaque3))


def exact_cty(common,people):
    need(0<len(people)<=128 and len(set(people))==len(people),"incomplete exact fictional CTY domain")
    rows=[]
    for i,val in enumerate(people):
        record=bytearray(178)
        raw=text(val)
        record[:4]=i.to_bytes(4,"little")
        record[34:34+len(raw)]=raw
        rows.append(bytes(record))
    return common+struct.pack("<HII",3,len(people),94+178*len(people))+b"".join(rows)


def decision_identity(people,roads,points,catalogues,bounds):
    def docket(rows):
        return [[x.site,x.numeric,x.opaque2,x.opaque3] for x in rows]
    return sha(jsonbytes(
        [people,roads,[[v.ident,v.title,v.note,v.city,v.rd,v.xy,v.parcel,v.s5] for v in points],
         [[c.code,c.name,c.mode,c.pitch,c.declared,docket(c.primary),docket(c.secondary)] for c in catalogues],
         bounds]))


def compile_plan(helpers,pages,expected_graph,people,roads,sites,cats,bounds):
    """Emit checked physical files from fictional, explicit, revision-bound observations."""
    co,_,_,pkg,pr,se=helpers
    need(binding(pages)==expected_graph==GRAPH,"cross-graph input refused")
    edges=read.graph_edges(pages)
    need(type(sites) is tuple and 0<len(sites)<=512 and type(cats) is tuple and 0<len(cats)<=16,
         "bounded authored source extent")
    source={}
    for site in sites:
        reviewed(site,edges,people,roads)
        need(site.ident not in source,"duplicate fictional civic proof key")
        source[site.ident]=site
    identity=decision_identity(people,roads,sites,cats,bounds)
    common=co.prefix(expected_graph,identity).replace(b"FICT-CORNERS",b"FICT-PDX016!",1)
    need(len(common)==84 and common.startswith(read.MARK),"bad disabled author prefix")
    cty=exact_cty(common,people)
    out=[]
    oracle={}
    seen_count=Counter()
    for c in cats:
        need(type(c) is Category and type(c.code) is int and 9100<=c.code<9200 and c.code not in oracle and
             type(c.mode) is int and c.mode in (1,2) and uint(c.declared) and
             type(c.primary) is tuple and bool(c.primary) and type(c.secondary) is tuple,
             "unreviewed or repeated authored catalogue")
        grid=se.Grid(*bounds,*c.pitch)
        streams=[]
        rows=[]
        for consumer, seq in enumerate((c.primary,c.secondary)):
            need(len(seq)<=512,"bounded per-catalogue occurrence count")
            used=set()
            buf=[]
            expected=[]
            for d in seq:
                need(type(d) is Decision and d.site in source and d.site not in used,
                     "no unique per-catalogue selection attestation")
                used.add(d.site)
                v=source[d.site]
                grid.key(*v.xy)
                key=v.parcel*4096+v.s5
                buf.append(encode_row(v,d,edges,people,roads))
                expected.append((v.title,roads[v.rd],d.numeric,v.city,people[v.city],v.note,*v.xy,key,d.opaque2,d.opaque3))
            # Canonical only for secondary cell ordering. Stable within cell;
            # no sorting or collapsing same-space occurrences by name.
            if consumer:
                order=sorted(range(len(expected)),key=lambda i:grid.key(*expected[i][6:8]))
                buf=[buf[i] for i in order]
                expected=[expected[i] for i in order]
            else:
                need([r[3] for r in expected]==sorted(r[3] for r in expected),
                     "primary reviewed plan must supply complete ascending cities")
            streams.append(tuple(buf))
            rows.append(tuple(expected))
            seen_count.update(used)
        oracle[c.code]=(c.name,c.mode,c.declared,(grid.dx,grid.dy,grid.nx,grid.ny),*rows)
        out.append(pkg.Category(c.code,text(c.name,64)[:-1],c.declared,c.mode,c.pitch,*streams))
    need(set(seen_count)==set(source),"civic input lost without explicit selection")
    payload=common+b"\x1a"+bytes(9)+pkg.compile_body(pr,se,bounds,len(people),tuple(out))
    physical=pkg.pack_zip1(payload)
    result=read.read(physical,cty,common,pages)
    verify(result,oracle,people,bounds)
    return physical,cty,common,result,oracle,identity


def verify(decoded,oracle,people,bounds):
    need(decoded["cities"]==people and decoded["bounds"]==bounds and
         tuple(decoded["categories"])==tuple(oracle),"authored PDX/CTY revision changed")
    for code,actual in decoded["categories"].items():
        reported=actual[:4]+tuple(tuple(r[:-1] for _,rs in deck for r in rs) for deck in actual[4:])
        need(reported==oracle[code],"ordinary well-shaped output contradicts reviewed distinct catalogue plans")
    return True


def stock_zip(repo,modules,co,physical,decoded):
    for n in ("native_boundaries","bitstream","graph_scope"):
        co.load(repo,n)
    codec=co.load(repo,"author_bitstream")
    make,out,stack=co.stock_vm(repo,modules)
    actual=[]
    reports=[]
    for a,b,n in decoded["pages"]:
        wire=physical[a:b]
        if len(wire)==n:
            # A stored page has no stock DEFLATE work; the transport layer did not run.
            actual.append(wire)
            reports.append({"stored_host_passthrough":True,"stock_output_bytes":0})
            continue
        captured=[]
        def instance():
            v=make()
            run=v.run
            def observe(buf,**kwargs):
                ret=run(buf,**kwargs)
                if kwargs.get("entry")==0x10aceac:
                    count=int.from_bytes(v.read(0x16000014,4),"little")
                    need(0<=count<=len(ret[0]),"stock raw inflate published unexpected extent")
                    captured.append(ret[0][:count])
                return ret
            v.run=observe
            return v
        receipt=codec.unpack_zmember(instance,out,stack,wire,n)
        raw=b"".join(captured)
        need(len(raw)==n and sha(raw)==receipt["output_sha256"],"stock ZIP1 raw-member projection differs")
        reports.append({"stored_host_passthrough":False,"stock_output_bytes":n,
                        "stock_output_sha256":sha(raw),"stock_blocks":len(captured)})
        actual.append(raw)
    result=b"".join(actual)
    need(result==decoded["logical"],"stock concatenated output differs from independent ZIP1 decoder")
    return result,reports


def native_inputs(repo):
    # These unmodified helpers use import names, so pin the exact local
    # modules first rather than resolving whatever is on a search path.
    pairs=((Path("omega_absolute_005/pdx_primary_mf5.py"),
            "d3f6f36e4c8fa626ba68b26645adc8295723ef02ad304f06a69284477288a127"),
           (Path("omega_absolute_006/pdx_secondary_mf6.py"),
            "90993441f2badebdc5fd234739962b907b4458c212502cf67234818b10dccb94"))
    for rel,pin in pairs:
        f=repo / TREE / rel
        raw=f.read_bytes()
        need(sha(raw)==pin,"unexpected disposable native input helper")
        spec=importlib.util.spec_from_file_location(rel.stem,f)
        m=importlib.util.module_from_spec(spec)
        sys.modules[rel.stem]=m
        exec(compile(raw,str(f),"exec"),vars(m))
    return (load(repo,"pdx_native_primary_mf5"),load(repo,"pdx_native_region_mf6"),
            load(repo,"pdx_native_tail_mf6"))


def matching_native_categories(blob,decoded,se):
    # Actual materialized bytes came from stock inflation, not a host oracle
    # replacement: preserve the exact source offsets delivered by read-back.
    def tail(r):
        return SimpleNamespace(wire=r[-1],city=r[3],x=r[6],y=r[7])
    out={}
    for code,(label,mode,_,(dx,dy,*_),p,s) in decoded["categories"].items():
        pe=tuple(row for row,_ in p)
        ps=tuple(tail(v) for _,rows in p for v in rows)
        ss=tuple((row,tuple(map(tail,rows))) for row,rows in s)
        off=decoded["directory_start"][1]+12*sum(len(x.secondary) for x in out.values())
        need(blob[off:off+12*len(ss)]==b"".join(struct.pack(">3I",*t) for t,_ in ss),
             "native input is not the exact linked secondary table")
        for section,start in ((p,decoded["payload_start"][0]),(s,decoded["payload_start"][1])):
            for triplet,rows in section:
                wire=b"".join(r[-1] for r in rows)
                at=start+triplet[2]
                need(blob[at:at+len(wire)]==wire,"stock-inflated wire bytes disagree")
        out[code]=SimpleNamespace(code=code,label=label,mode=mode,entries=pe,wire_rows=ps,secondary=ss,
                                  grid=se.Grid(*decoded["bounds"],dx,dy),
                                  secondary_index=(off,off+12*len(ss)))
    return out


def stock_controls(repo,modules,helpers,physical,decoded):
    co,*_,se=helpers
    np,nr,nt=native_inputs(repo)
    blob,z=stock_zip(repo,modules,co,physical,decoded)
    # Select exact independently checked table/row slices from the
    # actual stock-inflated logical bytes, not rebuilt substitute rows.
    cats=matching_native_categories(blob,decoded,se)
    maker=np.NativePDX(repo,modules)
    civic,kiosk=cats[9102],cats[9101]
    # Far addresses of valid rows in actual generated index. q=2 is existing
    # CTY (a named placeholder), not an out-of-domain or malformed input.
    cities=[
        maker.case(civic,1,35,"mode2_contained_nonkey_city"),
        maker.case(civic,2,0,"mode2_existing_CTY_empty_in_real_bucket"),
        maker.case(civic,3,2,"mode2_complete_boundary_city_not_split"),
        maker.case(kiosk,3,1,"mode1_exact_existing_CTY_bucket"),
        maker.case(kiosk,2,0,"mode1_existing_CTY_sparse_miss"),
    ]
    nr_vm=nr.NativeRegion(repo,modules)
    bag=tuple(row for row,_ in civic.secondary)
    sec_row=civic.secondary[-1][1][0]
    m=civic.grid.key(sec_row.x,sec_row.y)
    cls,visits,where,steps=nr_vm.fresh(civic,(sec_row.x,sec_row.y))
    hit,hc=nr_vm.find(bag,m,3)
    gap=bag[0][0]+1
    no,nc=nr_vm.find(bag,gap,3)
    other,oc=nr_vm.find(bag,gap,2)
    need(hit==bag[-1] and no is None and other==bag[0] and visits[0]==m,
         "native secondary shape, exact/gap branch or host-call placement")
    pair=civic.wire_rows[0],civic.secondary[0][1][0]
    need(pair[0].wire[:-4]==pair[1].wire[:-4] and pair[0].wire[-4:]!=pair[1].wire[-4:],
         "same row independent selector decision is missing")
    regional_only=next(row for _,rs in kiosk.secondary for row in rs if row.wire.startswith(b"KIOSK REGIONAL"))
    query=(civic.grid.xmin+191,civic.grid.ymin+197)
    tails=nt.readback(repo,modules,[(r,query) for r in (*pair,regional_only)])
    return {"zip1_stock_raw_members":z,"primary_controls":cities,"tail_controls":tails,
            "same_xy_s5_catalogue_selector_diff_retained":True,"secondary_only_row_retained":True,
            "secondary":{"stock_first_exact_cell":hit[0],"stock_cell_class":cls,"iterations":steps,
                         "stock_cells_visited":len(visits),"stock_sparse_exact_miss":True,
                         "negative_mode2_predecessor_instead":True,
                         "comparison_counts":[hc,nc,oc]},
            "scope":"real unchanged raw DEFLATE and NaviDB numeric windows; host provides exact checked data at cut points",
            "provider_calls_executed":False,"stock_header_identity_validated":False}


def original_controls(repo,modules,helpers,iso):
    _,_,_,pkg,pr,_=helpers
    evidence=pkg.helper(repo,"coherence")
    raw,mp0=pkg.frozen_stock_inputs(repo,"7184",iso,evidence)
    logical,sz=evidence.zip1(raw["PDX"],author=False)
    logical_cty,cz=evidence.zip1(raw["CTY"],author=False)
    # One ordinary in-bounds primary bucket from the exact read-only original,
    # not a new regional census or a source of author rows or any identity.
    stack=pr.stock_categories(logical,logical_cty)
    c=next(v for v in stack if v.mode==1 and 1<=v.entries[0][1]<=4)
    first,count,_=c.entries[0]
    result={"source_iso_sha256":ORIGINAL,"pdx_physical_sha256":sha(raw["PDX"]),
            "cty_physical_sha256":sha(raw["CTY"]),"mp0_sha256":mp0[0],
            "independent_primary_bounded_count":count,"zip1_pages":[sz,cz],
            "header_and_row_data_copied":False}
    if modules is not None:
        np,_,_=native_inputs(repo)
        result["native_primary_bounded_control"]=np.NativePDX(repo,modules).case(
            c,first,count,"pinned_BeNeLux_original_positive")
        # No private CTY ordinal/text/coordinates or original byte dump in report.
    return result


def reject(call,contains=None):
    try:
        call()
    except (ValueError,struct.error,zlib.error) as e:
        need(contains is None or contains in str(e),"negative reached wrong frontier: "+str(e))
        return True
    raise ValueError("negative accepted invalid authoring evidence")


def negatives(helpers,pages,plan,physical,cty,common,parsed,oracle):
    _,_,_,pkg,*_=helpers
    people,roads,points,cats,bb=plan
    def compile_new(qs=points,ls=cats,ps=pages):
        return compile_plan(helpers,ps,GRAPH,people,roads,qs,ls,bb)
    def shifted(offset,data):
        x=bytearray(parsed["logical"])
        x[offset:offset+len(data)]=data
        return pkg.pack_zip1(bytes(x))
    def loadx(p=physical,q=cty):
        return read.read(p,q,common,pages)
    other_cty=cty[:34]+b"Q"+cty[35:]
    other_page=dict(pages)
    p0=next(iter(pages))
    other_page[p0]=pages[p0][:-1]+bytes([pages[p0][-1]^1])
    p1,p2=parsed["directory_start"]
    d1,_=parsed["payload_start"]
    probe=parsed["categories"][9102][4][0][1][0][-1]
    numeric_pos=parsed["logical"].index(probe)+len(probe)-4
    legal_other=shifted(numeric_pos,(3).to_bytes(4,"big"))
    read_legal=loadx(legal_other)
    need(read_legal["rows"]==parsed["rows"],"same-shaped incorrect selector is not a meaningful negative")
    reassign=replace(points[0],xy=(points[0].xy[0],points[0].xy[1]+1))
    swap=replace(cats[0],primary=tuple(reversed(cats[0].primary)))
    missing=replace(cats[1],secondary=cats[1].secondary[:-2]+cats[1].secondary[-1:])
    altered=replace(cats[0].secondary[0],opaque3=None)
    no_word=replace(cats[0],secondary=(altered,*cats[0].secondary[1:]))
    wrong_source=replace(cats[0],secondary=(decide("UNATTESTED",2,1,1),*cats[0].secondary[1:]))
    return {
        "other_graph_revision_refused":reject(lambda:compile_new(ps=other_page),"cross-graph"),
        "foreign_cty_revision_refused":reject(lambda:loadx(q=other_cty),"nonmatching disabled CTY"),
        "zero_one_positional_guess_off_exact_road_refused":reject(lambda:compile_new(qs=(reassign,*points[1:])),"physical approach"),
        "duplicate_civic_claim_refused":reject(lambda:compile_new(qs=points+(points[0],)),"duplicate fictional civic"),
        "unattested_selection_refused":reject(lambda:compile_new(ls=(wrong_source,cats[1])),"attestation"),
        "unresolved_selector_refused":reject(lambda:compile_new(ls=(no_word,cats[1])),"catalogue words"),
        "implicit_secondary_selection_omission_refused":reject(lambda:compile_new(ls=(cats[0],missing)),"explicit selection"),
        "reverse_primary_city_order_refused":reject(lambda:compile_new(ls=(swap,cats[1])),"ascending cities"),
        "global_to_file_relative_primary_offset_refused":reject(lambda:loadx(shifted(p1+8,d1.to_bytes(4,"big"))),"global payload"),
        "second_catalogue_relative_secondary_offset_refused":reject(lambda:loadx(shifted(p2+2*12+8,bytes(4))),"global payload"),
        "secondary_key_does_not_own_xy_refused":reject(lambda:loadx(shifted(p2,(8).to_bytes(4,"big"))),"wrong grid cell"),
        "correct_shape_but_other_selector_refused":reject(lambda:verify(read_legal,oracle,people,bb),"contradicts reviewed"),
        "bad_zip1_trailing_physical_byte_refused":reject(lambda:loadx(physical+b"X"),"page framing"),
        "cross_role_count_mutation_refused":reject(lambda:loadx(shifted(150,(7).to_bytes(4,"big"))),"exhaustiveness"),
    }


def experiment(repo,modules=None,original=None):
    helpers=pinned_helpers(repo)
    pages,doc=graph_fixture(repo,*helpers[:3])
    plan=fixture(read.graph_edges(pages),doc)
    p,c,h,decoded,oracle,stamp=compile_plan(helpers,pages,GRAPH,*plan)
    derived={}
    for code,a in decoded["categories"].items():
        derived[code]={"label":a[0],"mode":a[1],"declared_supplied_count":a[2],
                       "primary_buckets":[list(b) for b,_ in a[4]],
                       "secondary_buckets":[list(b) for b,_ in a[5]]}
    n=negatives(helpers,pages,plan,p,c,h,decoded,oracle)
    stock={"state":"not_executed"}
    if modules is not None:
        import pypcode
        need(sys.version_info[:2]==(3,12) and pypcode.__version__=="3.3.3" and not sys.flags.optimize,
             "use pinned Python3.12 / PyPcode3.3.3 / no -O for stock controls")
        stock=stock_controls(repo,modules,helpers,p,decoded)
    original_result=None if original is None else original_controls(repo,modules,helpers,original)
    payloads={"PDX.NON_DRIVABLE.zip1":p,"CTY.NON_DRIVABLE.logical":c,
              **{f"PARCEL-{i}.NON_DRIVABLE.page":page for i,page in sorted(pages.items())}}
    result={"schema":SCHEMA,"base_commit":BASE,"status":"BLOCKER 001 / NO_GO",
            "graph_sha256":GRAPH,"author_decision_sha256":stamp,"common_disabled_sha256":sha(h),
            "files":{name:{"bytes":len(raw),"sha256":sha(raw)} for name,raw in sorted(payloads.items())},
            "source":"fully fictional, non-OEM categories and no real address or approach data",
            "roles":{"PDX":"full disabled physical ZIP1, independent catalogues; not installed",
                     "CTY":"complete paired disabled ordinal/name probe; no real municipalities"},
            "cty_records":len(decoded["cities"]),"graph_typed_edges":len(decoded["edges"]),
            "pdxtype":26,"pdx_logical_bytes":len(decoded["logical"]),"pdx_logical_sha256":sha(decoded["logical"]),
            "zip1_pages":len(decoded["pages"]),"primary_secondary_rows":decoded["rows"],
            "categories":derived,"negatives":n,"stock_readback":stock,"original_readonly":original_result,
            "pdx_selectors_inferred":False,"road_approach_geometric_guess":False,
            "h26_authored_real_points":0,"h26_changed":False,"live_CTY_open":False,
            "live_PDX_open":False,"zone_created":False,"iso_created":False,"accepted_gates":[]}
    return payloads,jsonbytes(result)


def save(out,files,receipt):
    need(out.name.endswith(EO) and out.parent.is_dir() and not out.exists() and not out.is_symlink(),
         "require fresh disabled .NON_DRIVABLE.pdx output")
    out.mkdir(mode=0o700)
    names={**files,"RECEIPT.json":receipt}
    try:
        for k,v in names.items():
            with (out/k).open("xb") as handle:
                handle.write(v)
        need(all((out/k).read_bytes()==v for k,v in names.items()),"output readback mismatch")
    except BaseException:
        for k in names:
            (out/k).unlink(missing_ok=True)
        out.rmdir()
        raise


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","output"):
        ap.add_argument("--"+k,type=Path,required=True)
    for k in ("modules","original"):
        ap.add_argument("--"+k,type=Path)
    a=ap.parse_args()
    try:
        need(a.output.name.endswith(EO) and a.output.parent.is_dir() and not a.output.exists() and
             not a.output.is_symlink(),"require fresh disabled .NON_DRIVABLE.pdx output")
        files,receipt=experiment(a.repo,a.modules,a.original)
        save(a.output,files,receipt)
    except (ValueError,ImportError,OSError,subprocess.SubprocessError,struct.error,zlib.error) as exc:
        ap.exit(2,"refused: "+str(exc)+"\n")
    sys.stdout.buffer.write(receipt)


if __name__=="__main__":
    main()
