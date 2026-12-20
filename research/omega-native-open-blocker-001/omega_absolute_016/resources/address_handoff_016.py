#!/usr/bin/env python3
"""Verify evidence handoff across exact OMEGA 015/016 graph generations.

A local typed graph receipt cannot manufacture a named S7/CTY approach.
No graph is remapped, no resources are enabled or published by this command.
"""
import argparse
import json
import os
from pathlib import Path
import stat
import struct
import subprocess

import author_pdx_016 as a
import pdx_read_016 as r

OLD_RECEIPT = "57f98c0adf9c025354dd939f3d241e037b29b749e09ae735d5053aa105055b71"
HOLD = "BLOCKER 001 / NO_GO"


def read_private(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as source:
        before=os.fstat(source.fileno())
        a.need(stat.S_ISREG(before.st_mode) and 0<before.st_size<=limit,"private input is not a bounded regular file")
        data=source.read(limit+1)
        after=os.fstat(source.fileno())
        a.need((before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
               (after.st_size,after.st_mtime_ns,after.st_ctime_ns) and len(data)==before.st_size,
               "private input changed during read")
    return data


def json_strict(raw):
    def unique(pairs):
        out=dict(pairs)
        a.need(len(out)==len(pairs),"duplicate receipt key")
        return out
    return json.loads(raw,object_pairs_hook=unique)


def xyz_binding(road_layout):
    a.need(road_layout.parent.name.endswith(".NON_DRIVABLE") and not road_layout.is_symlink() and
           not road_layout.parent.is_symlink(),"require independent disabled Road 016 output")
    raw=read_private(road_layout/"binding.json",1<<18)
    lock=json_strict(raw)
    a.need(lock["schema"]=="omega016-private-typed-bind-v1" and lock["layout"]==road_layout.name and
           lock["release"]==HOLD and lock["variant"]=="MIXED" and not lock["native_provider"] and
           0<len(lock["page_sha256"])<=16,"wrong separate Road 016 provenance")
    members={}
    for stem,h in sorted(lock["page_sha256"].items()):
        a.need(stem and stem.isascii() and stem.isalnum(),"not a plain parcel artifact identifier")
        data=read_private(road_layout/(stem+".NON_DRIVABLE.page"),16384)
        a.need(a.sha(data)==h,"different actual road parcel bytes")
        ids={x["parcel"] for x in lock["owners"] if x["part"]==stem}
        a.need(len(ids)==1,"road receipt part does not identify one parcel")
        n=ids.pop()
        a.need(a.uint(n,16) and n not in members,"duplicate or invalid physical source parcel")
        members[n]=data
    a.need(a.sha(a.jsonbytes([lock["layout"],lock["semantic_sha256"],lock["page_sha256"]]))==
           lock["revision_sha256"],"actual road revision does not match its physical ledger")
    return members,lock,a.sha(raw)


def old_names(repo,helpers,pages,doc):
    co,_,_,pkg,_,_=helpers
    book=read_private(repo / a.TREE / "omega_absolute_015/resources/CORNERS-PHYSICAL-015.json",1<<17)
    a.need(a.sha(book)==OLD_RECEIPT,"different immutable 015 evidence receipt")
    old=json_strict(book)
    a.need(old["fictional_graph_sha256"]==a.GRAPH==a.binding(pages),"015 physical graph changed")
    rev=old["authored_label_revision_sha256"]
    a.need(a.sha(a.jsonbytes(doc["roads"]))==rev,"015 RD/TYP source revision changed")
    head=co.prefix(a.GRAPH,rev)
    rd,ty=co.build_names(doc,head,pages)
    pg=pkg.pack_zip1(ty)
    a.need({f:{"bytes":len(b),"sha256":a.sha(b)} for f,b in (
        ("RD.NON_DRIVABLE.logical",rd),("TYP.NON_DRIVABLE.zip1",pg))}==
        {f:old["files"][f] for f in ("RD.NON_DRIVABLE.logical","TYP.NON_DRIVABLE.zip1")},
        "recreated 015 RD/TYP bytes differ from published receipts")
    unpacked,_=r.unpack_zip(pg)
    t,n,m=struct.unpack_from("<HII",unpacked,84)
    a.need((t,m)==(1,len(unpacked)) and m==94+54*n,"TYP extent")
    endings=tuple(unpacked[94+54*i+13:94+54*(i+1)].split(b"\0",1)[0].decode("ascii") for i in range(n))
    t,n,m=struct.unpack_from("<HII",rd,84)
    a.need((t,m)==(4,len(rd)) and m==94+60*n,"RD extent")
    names=[]
    for i in range(n):
        p=94+60*i
        label=rd[p+24:p+60].split(b"\0",1)[0].decode("ascii")
        t=struct.unpack_from("<H",rd,p+5)[0]
        a.need(t<len(endings),"broken RD->TYP link")
        names.append(label + ((" "+endings[t]) if endings[t] else ""))
    return head,tuple(names),rev


def experiment(repo,pdx,road_layout=None):
    a.need(pdx.name.endswith(a.EO) and not pdx.is_symlink(),"require independent disabled PDX output")
    helpers=a.pinned_helpers(repo)
    pages,doc=a.graph_fixture(repo,*helpers[:3])
    s=a.fixture(r.graph_edges(pages),doc)
    phy,cty,common,baseline,oracle,stamp=a.compile_plan(helpers,pages,a.GRAPH,*s)
    q=read_private(pdx/"PDX.NON_DRIVABLE.zip1",r.LIMIT)
    c=read_private(pdx/"CTY.NON_DRIVABLE.logical",r.LIMIT)
    actual={n:read_private(pdx/f"PARCEL-{n}.NON_DRIVABLE.page",65535) for n in pages}
    a.need((q,c,actual)==(phy,cty,pages),"different exact PDX build revision on disk")
    real=r.read(q,c,common,actual)
    old_head,street_names,rev=old_names(repo,helpers,actual,doc)
    a.need(common!=old_head,"separate disabled editions lost their border")
    matched=0
    for cat in real["categories"].values():
        for side in cat[4:]:
            for _,rows in side:
                for item in rows:
                    rd=real["edges"][item[8]][0]
                    a.need(item[1]==street_names[rd],"PDX link disagrees with exact 015 named S7 -> RD+TYP")
                    matched+=1
    a.need(matched==sum(real["rows"]),"lost a physical name link")
    marked=bytearray(c)
    marked[:84]=old_head
    prior_bad=a.reject(lambda:r.read(q,bytes(marked),common,actual),"nonmatching disabled CTY")
    result={"schema":"omega016-address-graph-handoff-v1","status":HOLD,"pdx_graph_sha256":a.GRAPH,
            "pdx_author_decision_sha256":stamp,"pdx_physical_sha256":a.sha(q),
            "pdx_companion_cty_sha256":a.sha(c),"corners_015_receipt_sha256":OLD_RECEIPT,
            "corners_rd_typ_exact_revision_sha256":rev,
            "pdx_to_pinned_015_named_road_links":matched,
            "pdx_and_015_corners_share_exact_graph_pages":True,
            "mixed_015_materialized_header_refused":prior_bad,
            "same_stock_edition_proven":False,"same_live_provider_proven":False,
            "map_or_release_generated":False}
    if road_layout is not None:
        rdpages,rdlock,rdsha=xyz_binding(road_layout)
        s7_counts=[struct.unpack_from("<H",p,30)[0] for _,p in sorted(rdpages.items())]
        a.need(len(rdpages)==3 and not any(s7_counts),"independent tested road release unexpectedly has named S7")
        no=a.reject(lambda:a.compile_plan(helpers,rdpages,a.GRAPH,*s),"cross-graph")
        no_independent=a.reject(lambda:r.graph_edges(rdpages),"parcel section extents")
        result["road_016"]={"verified_physical_page_count":len(rdpages),
                            "exact_actual_binding_sha256":rdsha,
                            "physical_revision_sha256":rdlock["revision_sha256"],
                            "s7_counts_by_physical_parcel":s7_counts,
                            "cross_revision_authoring_refused":no,
                            "no_independent_name_or_local_approach_contract":no_independent,
                            "pdx_or_s8_descriptors_written":0}
    return result


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--repo",type=Path,required=True)
    cli.add_argument("--pdx-output",type=Path,required=True)
    cli.add_argument("--road-layout",type=Path)
    args=cli.parse_args()
    try:
        res=experiment(args.repo,args.pdx_output,args.road_layout)
    except (ValueError,OSError,KeyError,TypeError,struct.error,subprocess.SubprocessError) as exc:
        cli.exit(2,"refused: "+str(exc)+"\n")
    print(a.jsonbytes(res).decode("ascii"),end="")


if __name__=="__main__":
    main()
