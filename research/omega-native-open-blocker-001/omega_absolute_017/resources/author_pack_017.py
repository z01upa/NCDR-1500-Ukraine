#!/usr/bin/env python3
"""Compile one named Road017 revision into an explicitly disabled address pack.

S8 is consumed directly from the compiled S5/S7/S8 road bytes. This library
does not infer Civic/POI selectors, implicit intersection membership or an
OEM identity. All civic evidence comes from the pinned fictitious plan.
"""
from __future__ import annotations

import argparse
from collections import Counter
import importlib.util
from pathlib import Path
import re
import struct
import subprocess
import sys
from types import SimpleNamespace
import zlib

import pack_read_017 as rd

BASE="ee85fdb6b2f02438f717166de725df54c5fe9ee6"
ROOT=Path(__file__).resolve().parent
TREE=Path("research/omega-native-open-blocker-001")
FIXTURE_SHA=rd.INTENT_SHA
PINS={
    "pdx_read_016":("omega_absolute_016/resources/pdx_read_016.py","62d2190c28f6b84a77afa3ae7676cd56994a736dd7df2c6f51fc8299178b1b65"),
    "author_pdx_016":("omega_absolute_016/resources/author_pdx_016.py","3138e6c24f9c2e2a0f2fc90fa22b4f41a32ee6966a03647793225de81c85444b"),
}
need=rd.need


def helpers(repo):
    head=subprocess.check_output(("git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"),text=True,timeout=12).strip()
    need(head==BASE,"exact OMEGA016 checkout required")
    for name,(rel,pin) in PINS.items():
        p=repo/TREE/rel
        raw=p.read_bytes()
        need(rd.sha(raw)==pin,"previous resource library changed")
        spec=importlib.util.spec_from_file_location(name,p)
        m=importlib.util.module_from_spec(spec)
        sys.modules[name]=m
        exec(compile(raw,str(p),"exec"),vars(m))
    old=sys.modules["author_pdx_016"]
    co=old.load(repo,"corners_resource_015")
    co.load(repo,"s8_evidence_014")
    cw=co.load(repo,"corners_wire_014")
    pkg=co.load(repo,"pdx_pack_010")
    return old,co,cw,pkg,pkg.helper(repo,"primary"),pkg.helper(repo,"secondary")


def fixture():
    raw=rd.bounded(ROOT/"ATTESTATIONS-017.fixture.json")
    need(rd.sha(raw)==FIXTURE_SHA,"wrong reviewed fictional author plan")
    return raw,rd.parse(raw)


def ascii_field(s, width=None, *, optional=False):
    need(type(s) is str and (optional or s) and re.fullmatch(r"[A-Z0-9 ]*",s),
         "unsupported fictional text")
    raw=s.encode("ascii")
    if width is None:
        need(0<len(raw)<96,"outside supported bounded POI text")
        return raw+b"\0"
    need(len(raw)<=width,"field exceeds authored wire width")
    return raw.ljust(width,b"\0")


def envelope(common, role, count, body):
    need(role in rd.KINDS and type(count) is int and 0<count<65536 and bool(body),
         "unproved or empty experimental role")
    full=role in ("CTY","RD","TYP")
    return common+struct.pack("<HII",rd.KINDS[role],count,len(body)+(rd.HEADER if full else 0))+body


def compile_names(road, graph, common, cities):
    need(len(cities)==len(set(cities)) and 1<=len(cities)<=128,"invalid fictional CTY domain")
    ct=bytearray()
    for i,name in enumerate(cities):
        row=bytearray(178)
        row[:4]=i.to_bytes(4,"little")
        field=ascii_field(name,76)
        need(field[-1]==0,"CTY needs terminator")
        row[34:110]=field
        ct.extend(row)
    suffixes=[]
    rb=bytearray()
    for row in road["roads"]:
        i,suffix=row["rd"],row["suffix"]
        if suffix not in suffixes:
            suffixes.append(suffix)
        ends={tuple(e["typed_xyz"][:2]) for v in graph["edges"].values() if v["rd"]==i for e in v["ends"]}
        need(ends,"unreferenced source RD")
        lo=[min(p[j] for p in ends) for j in range(2)]
        hi=[max(p[j] for p in ends) for j in range(2)]
        b=bytearray(60)
        struct.pack_into("<H",b,5,suffixes.index(suffix))
        struct.pack_into("<4i",b,8,*lo,hi[0]-lo[0],hi[1]-lo[1])
        b[24:]=ascii_field(row["stem"],36)
        rb+=b
    ty=b"".join(bytes(13)+ascii_field(z,41,optional=True) for z in suffixes)
    return {"CTY":envelope(common,"CTY",len(cities),ct),
            "RD":envelope(common,"RD",len(road["roads"]),rb),
            "TYP":envelope(common,"TYP",len(suffixes),ty)}


def compile_corners(graph, common, corner_plan):
    id_by_head={}
    for key,head in graph["heads"].items():
        ident=head["node"]
        need(ident not in id_by_head,"typed S4 proof not unique")
        id_by_head[ident]=key
    names=graph["street_names"]
    by_owner={i:[] for i in names}
    seen=set()
    for owner,target,node in corner_plan:
        need(type(owner) is int and type(target) is int and owner in names and target in names and
             owner!=target and (owner,target) not in seen and node in id_by_head,
             "corner direction lacks unique explicit source evidence")
        head=id_by_head[node]
        need({owner,target}<=graph["heads"][head]["rd"],"selected heads do not carry both named S7 arms")
        seen.add((owner,target))
        by_owner[owner].append((target,head,names[target].encode("ascii")))
    io=bytearray(); il=bytearray()
    for owner,seq in by_owner.items():
        need(2<=len(seq)<96,"unproved implicit or sparse corner group is held, never filled")
        io.extend(struct.pack("<IH",rd.HEADER+len(il),len(seq)))
        for t,k,name in seq:
            il.extend(struct.pack("<II",t,k)+bytes(3)+name+b"\0")
    # Non-symmetry and two distinct actual choices for reciprocal pair.
    by_pair={(owner,target):h for owner,rs in by_owner.items() for target,h,_ in rs}
    need((1,3) in by_pair and (3,1) not in by_pair and by_pair[0,1]!=by_pair[1,0],
         "fixture does not discriminate inferred symmetric corner selection")
    return ({"IOF":envelope(common,"IOF",len(by_owner),io),
            "IL":envelope(common,"IL",len(seen),il)},{o:tuple(v) for o,v in by_owner.items()})


def source_sites(graph, plan):
    lookup={}
    for k,x in graph["edges"].items():
        ident=x["part"],x["edge"]
        need(ident not in lookup,"multiple physical occurrences for same source and parcel")
        lookup[ident]=(k,x)
    anchors={}
    city_by_part={"A":0,"B":2,"C":3}
    for ident,title,city,part,source,a,b,xy,q,side in plan["sites"]:
        need(ident not in anchors and (part,source) in lookup and city_by_part.get(part)==city,
             "unattested or duplicate fictional site")
        k,row=lookup[part,source]
        need(not any(e["foreign"] for e in row["ends"]) and [e["node"] for e in row["ends"]]==[a,b],
             "wanted local physical typed approach, not a nearest/foreign edge")
        (ax,ay),(bx,by)=(e["typed_xyz"][:2] for e in row["ends"])
        x,y=xy
        need(((bx-ax)*(y-ay)==(by-ay)*(x-ax) and min(ax,bx)<x<max(ax,bx)) or
             (ax==bx==x and min(ay,by)<y<max(ay,by)),
             "named approach not a vetted interior point")
        need(min(ay,by)<=y<=max(ay,by),"fictional interior point disagrees with ordered road")
        if q is not None:
            evidence=graph["s8"].get((k,side,q))
            need(evidence and evidence["xy"]==xy and evidence["edge"]==source and evidence["rd"]==row["rd"],
                 "house approach/side unproved by actual S8")
        else:
            need(side is None,"unproved side without a civic number")
        anchors[ident]={"key":k,"road":row["rd"],"city":city,"xy":tuple(xy),"title":title,
                        "s8_number":q,"s8_side":side,"edge":source}
    return anchors


def compile_pdx(graph, plan, common, library):
    _,_,_,pkg,pr,se=library
    sites=source_sites(graph,plan)
    names=graph["street_names"]; cities=tuple(plan["cities"]); bounds=tuple(plan["bounds"])
    inputs=[]
    oracle={}
    source_occurrences=Counter()
    for c in plan["categories"]:
        code=c["code"]
        need(type(code) is int and 9170<=code<=9179 and code not in oracle,
             "unsupported or repeated fictional PDX category")
        deck=[]
        joined=[]
        grid=se.Grid(*bounds,*c["pitch"])
        for i,stream in enumerate((c["primary"],c["secondary"])):
            entries=[]
            known=set()
            for ident,n,s2,s3 in stream:
                need(ident in sites and ident not in known and type(n) is int and 0<=n<2**32
                     and type(s2) is int and 1<=s2<=7 and type(s3) is int and 1<=s3<=3,
                     "explicit distinct POI catalogue selection required")
                known.add(ident); source_occurrences[ident]+=1
                p=sites[ident]
                x,y=p["xy"]; label=names[p["road"]]; city=p["city"]; cname=cities[city]
                need(p["s8_number"] is None or p["s8_number"]==n,"POI number contradicts authored S8")
                note="FICTIONAL HOUSE TEST" if p["s8_number"] is not None else "FICTIONAL LANDMARK"
                row=(ascii_field(p["title"])+ascii_field(label)+struct.pack(">II",n,city)+
                     ascii_field(cname)+ascii_field(note)+struct.pack(">iiIII",x,y,p["key"],s2,s3))
                fields=(p["title"],label,n,city,cname,note,x,y,p["key"],s2,s3)
                entries.append((grid.key(x,y),row,fields))
            if i:
                entries.sort(key=lambda e:e[0])
            deck.append(tuple(e[1] for e in entries))
            joined.append(tuple(e[2] for e in entries))
        category=pkg.Category(code,ascii_field(c["name"])[:-1],c["declared"],c["mode"],tuple(c["pitch"]),*deck)
        inputs.append(category)
        oracle[code]=(c["name"],c["mode"],c["declared"],(grid.dx,grid.dy,grid.nx,grid.ny),*joined)
    need(set(source_occurrences)==set(sites),"orphaned explicit POI source")
    raw=common+b"\x1a"+bytes(9)+pkg.compile_body(pr,se,bounds,len(cities),tuple(inputs))
    return raw,oracle,sites


def require_match(decoded, expected_pdx, expected_corners, plan):
    need(decoded["cities"]==tuple(plan["cities"]) and decoded["pdx"]["bounds"]==tuple(plan["bounds"]) and
         decoded["corners"]==expected_corners and tuple(decoded["pdx"]["categories"])==tuple(expected_pdx),
         "independent consumer disagrees with membership or civic name")
    for code,x in decoded["pdx"]["categories"].items():
        a=x[:4]+tuple(tuple(r[:-1] for _,rs in seq for r in rs) for seq in x[4:])
        need(a==expected_pdx[code],"valid-shaped content contradicts reviewed typed source decision")


def native(repo,modules,lib,wires,decoded):
    old,co,cw,pkg,pr,se=lib
    import pypcode
    need(sys.version_info[:2]==(3,12) and pypcode.__version__=="3.3.3" and not sys.flags.optimize,
         "use the pinned Python/PyPCode native-component environment")
    five={r:wires[r] for r in co.ROLES}
    original_shapes={r:decoded["logical"][r] for r in co.ROLES}
    logical,zip_report=co.stock_zip_pages(repo,modules,five,original_shapes)
    exp={owner:rows for owner,rows in decoded["corners"].items()}
    # The detached caller owns a 60-byte input window for the ordinary
    # stock text-copy leaf. Supply explicit non-file tail guard bytes so
    # the final NUL-terminated row is just as well backed as interior rows.
    # Neither the resource framing nor its logical body includes the guard.
    body=logical["IL"][rd.HEADER:]
    io=logical["IOF"][rd.HEADER:]
    counts=cw.native(repo,modules,io,body+bytes(60),exp)
    need(cw.native(repo,modules,io,body+bytes([0x55])*60,exp)==counts,
         "detached ordinary row projection depends on host guard bytes")
    hdr=co.stock_numeric(repo,modules,logical)
    header,ps=old.stock_zip(repo,modules,co,wires["PDX"],decoded["pdx"])
    cats=old.matching_native_categories(header,decoded["pdx"],se)
    np,nr,nt=old.native_inputs(repo)
    p=np.NativePDX(repo,modules)
    c=cats[9170]; m2=cats[9171]
    positive=p.case(c,0,2,"fictional_pinned_exact_west_owner")
    miss=p.case(c,1,0,"fictional_declared_CTY_no_primary_owner")
    bounded=p.case(m2,0,1,"fictional_cross_CTY_bucket_numeric_filter")
    a=nr.NativeRegion(repo,modules)
    sec=tuple(k for k,_ in c.secondary)
    j,steps=a.find(sec,sec[-1][0],3)
    need(j==sec[-1],"stock secondary exact bucket")
    gap=next((x[0]+1 for x,y in zip(sec,sec[1:]) if y[0]-x[0]>1),None)
    need(gap is not None,"missing bounded secondary miss case")
    no,t=a.find(sec,gap,3)
    need(no is None,"stock sparse secondary result should miss")
    by_name={z.wire.split(b"\0",1)[0]:z for z in c.wire_rows}
    lo,hi=by_name[b"MID LOWER TERRACE"],by_name[b"MID UPPER TERRACE"]
    need((lo.x,lo.y)==(hi.x,hi.y) and lo.wire[-12:-8]!=hi.wire[-12:-8],
         "negative: equal coordinates collapsed distinct typed keys")
    tails=nt.readback(repo,modules,[(z,(2430,0)) for z in (lo,hi,c.wire_rows[0])])
    return {"ordinary_corner_header_fields":hdr,"corner_zip1":zip_report,"corner_projection":counts,"corner_host_guard_bytes_not_on_disk":60,
            "pdx_zip1":ps,"pdx_primary":(positive,miss,bounded),
            "pdx_secondary":{"exact_comparisons":steps,"miss_comparisons":t},
            "pdx_distinct_same_xy_tails":tails,"live_file_provider_or_oem_acceptance":False}


def reject(fn, reason):
    try:
        fn()
    except (ValueError,KeyError,struct.error,zlib.error) as e:
        need(reason in str(e),"negative hit unintended boundary: "+str(e))
        return True
    raise ValueError("negative control unexpectedly succeeded")


def build(repo,road,modules=None,original=None):
    lib=helpers(repo)
    old,_,_,pkg,_,_=lib
    intent,plan=fixture()
    need(road["source_sha256"]==plan["source_road_fixture_sha256"],"resource source is not the reviewed road fixture")
    g=rd.named_graph(road)
    common=rd.common_prefix(road)
    l=compile_names(road,g,common,plan["cities"])
    corners,x=compile_corners(g,common,plan["corners"])
    pdx,y,sites=compile_pdx(g,plan,common,lib)
    l.update(corners)
    l["PDX"]=pdx
    files={k:(pkg.pack_zip1(v) if rd.FILES[k].endswith(".zip1") else v) for k,v in l.items()}
    read=rd.decode(road,files)
    need(read["logical"]==l,"transport decoding differs from compiled bytes")
    require_match(read,y,x,plan)
    rd.verify_intent(read,plan)

    ny=bytearray(l["PDX"])
    needle=next(wire for _,rs in read["pdx"]["categories"][9170][4] for wire in rs if wire[0]=="MID LOWER TERRACE")
    twin=next(wire for _,rs in read["pdx"]["categories"][9170][4] for wire in rs if wire[0]=="MID UPPER TERRACE")
    at=l["PDX"].index(needle[-1])+len(needle[-1])-12
    ny[at:at+4]=twin[-1][-12:-8]
    io=bytearray(l["IOF"])
    struct.pack_into("<I",io,rd.HEADER,95)
    typ=bytearray(l["TYP"]); typ[rd.HEADER+13]=ord("X")
    north=bytearray(l["CTY"]); north[48]=ord("Q")

    def broken_s8():
        bad=dict(g)
        bad["s8"]=dict(g["s8"])
        site=sites["WEST-EVEN"]
        del bad["s8"][(site["key"],site["s8_side"],site["s8_number"])]
        return source_sites(bad,plan)

    def bad_selector():
        z=bytearray(l["PDX"])
        n=l["PDX"].index(needle[-1])+len(needle[-1])-4
        struct.pack_into(">I",z,n,3 if needle[10]!=3 else 2)
        folded=rd.decode(road,{**files,"PDX":pkg.pack_zip1(z)})
        return require_match(folded,y,x,plan)

    negative={
        "same_XY_foreign_typed_S5_rejected":reject(lambda:rd.decode(road,{**files,"PDX":pkg.pack_zip1(ny)}),"named S7"),
        "bad_IL_pointer_rejected":reject(lambda:rd.decode(road,{**files,"IOF":pkg.pack_zip1(io)}),"IOF pointer"),
        "other_Typ_label_rejected":reject(lambda:rd.decode(road,{**files,"TYP":pkg.pack_zip1(typ)}),"name changed"),
        "foreign_common_header_rejected":reject(lambda:rd.decode(road,{**files,"CTY":bytes(north)}),"foreign disabled resource edition"),
        "missing_s8_side_rejected":reject(broken_s8,"house approach"),
        "same_shape_other_selector_rejected":reject(bad_selector,"contradicts reviewed"),
        "zip1_trailing_byte_rejected":reject(lambda:rd.decode(road,{**files,"IOF":files["IOF"]+b"A"}),"page cursor"),
    }
    proof=native(repo,modules,lib,files,read) if modules is not None else {"state":"not_executed"}
    original_check=None if original is None else old.original_controls(repo,modules,
                      (lib[1],None,None,*lib[3:]),original)
    artifacts={rd.FILES[k]:v for k,v in files.items()}
    atlas_sites={site:{"physical_s5":p["key"],"rd":p["road"],"xy":list(p["xy"]),
                       "s8_number":p["s8_number"],"s8_side":p["s8_side"]} for site,p in sites.items()}
    doc={"schema":rd.SCHEMA,"base_commit":BASE,"status":"BLOCKER 001 / NO_GO",
         "edition_sha256":road["edition_sha256"],"revision_sha256":road["revision_sha256"],
         "common_disabled_sha256":rd.sha(common),"intent_sha256":rd.sha(intent),
         "output_roles":sorted(files),"files":{k:{"bytes":len(v),"sha256":rd.sha(v)} for k,v in sorted(artifacts.items())},
         "logical_sha256":{k:rd.sha(v) for k,v in sorted(l.items())},
         "graph_pages_sha256":{str(k):rd.sha(v) for k,v in sorted(g["pages"].items())},
         "pdx_primary_secondary_rows":read["pdx"]["rows"],"exact_typed_s5_count":len(g["edges"]),
         "exact_s8_rows_in_graph":len(g["s8"]),"corner_rows":sum(map(len,read["corners"].values())),
         "city_names":read["cities"],"street_names":read["street_names"],"sites":atlas_sites,
         "role_counts":read["counts"],"mapping_negative_controls":negative,"stock_ordinary_windows":proof,
         "original_readonly_control":original_check,"pdx_selectors_inferred":False,
         "real_civic_approach_emitted":False,"implicit_corners_emitted":False,"source_is_fictional":True,
         "copied_original_identity":False,"iso_created":False,"installed":False,"accepted_gates":[]}
    return {**artifacts,rd.INTENT:intent},rd.encode(doc)


def save(path,artifacts,proof):
    need(path.name.endswith(".NON_DRIVABLE") and path.parent.is_dir() and not path.exists()
         and not path.is_symlink(),"fresh .NON_DRIVABLE package directory required")
    path.mkdir(mode=0o700)
    added=[]
    try:
        for name,raw in {**artifacts,rd.RECEIPT:proof}.items():
            f=path/name
            with f.open("xb") as handle:
                added.append(f)
                handle.write(raw)
        need(all((path/n).read_bytes()==v for n,v in {**artifacts,rd.RECEIPT:proof}.items()),"private write readback")
    except BaseException:
        for f in added:
            f.unlink(missing_ok=True)
        path.rmdir()
        raise


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ("repo","road-layout","output"):
        p.add_argument("--"+flag,type=Path,required=True)
    for flag in ("modules","original"):
        p.add_argument("--"+flag,type=Path)
    a=p.parse_args(argv)
    try:
        need(a.output.name.endswith(".NON_DRIVABLE") and not a.output.exists() and not a.output.is_symlink(),
             "fresh .NON_DRIVABLE package directory required")
        road=rd.open_road(a.road_layout)
        artifacts,proof=build(a.repo,road,a.modules,a.original)
        save(a.output,artifacts,proof)
    except (ValueError,KeyError,TypeError,ImportError,OSError,subprocess.SubprocessError,struct.error,zlib.error) as e:
        p.exit(2,"resource pack held: "+str(e)+"\n")
    sys.stdout.buffer.write(proof)


if __name__=="__main__":
    main()
