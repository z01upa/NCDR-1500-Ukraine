#!/usr/bin/env python3
"""Produce an interoperable *disabled* road/S7/S8 transaction for exact lab inputs."""
from argparse import ArgumentParser
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import struct
import subprocess
import sys

import road_readback_017 as read

HERE=Path(__file__).absolute().parent
TREE=Path("research/omega-native-open-blocker-001")
FIXTURE=HERE/"ROAD-FIXTURE-017.json"
FIXTURE_SHA="d2af8b9d03c4608586dacd1815a23019520e47543ac735e48e28b9e8892cec83"
SUFFIX=".NON_DRIVABLE"
NEEDED={
 "road_readback_016":("omega_absolute_016/road/road_readback_016.py","656b455e5c46b84fa7670cfc078a175fc408609d405424700808f8974d05618e"),
 "author_road_016":("omega_absolute_016/road/author_road_016.py","115646354216a3fa0f5540347965aa3e023fe7332747277235f70dfa11f78da1"),
 "road_controls_016":("omega_absolute_016/road/road_controls_016.py","21eace4a7db98b955e4ad8d9b55b4780f923c10f0b7d154b6c93074a469b94a0"),
 "omega017_s8_layout":("omega_absolute_012/resources/s8_layout_012.py","aa09fb57603a375db49b28157bf24e3f9d80b248649f98d1257fa1b8ff5ae731"),
}
need=read.need


def exact(repo):
    code=subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                 text=True,timeout=15).strip()
    need(code==read.BASE,"require exact immutable OMEGA016 source")
    return code


def load(repo,name):
    rel,digest=NEEDED[name]
    path=Path(repo)/TREE/rel
    raw=read.bounded(path,128_000)
    need(read.sha(raw)==digest,"frozen helper changed: "+name)
    spec=spec_from_file_location(name,path)
    module=module_from_spec(spec)
    sys.modules[name]=module
    exec(compile(raw,str(path),"exec"),vars(module))
    return module


def helpers(repo):
    exact(repo)
    load(repo,"road_readback_016")
    return load(repo,"author_road_016"),load(repo,"omega017_s8_layout")


def load_source(path):
    b=read.bounded(path,400_000)
    if path==FIXTURE:
        need(read.sha(b)==FIXTURE_SHA,"shipped fictional fixture revision differs")
    return read.unique_json(b)


def put_names(raw,rows):
    """Write ordered S7 with exact names and no layout-dependent label guessing."""
    # Legacy writer deliberately empties S6--10. Refuse other generations.
    need(len(raw)>=46 and struct.unpack_from("<11H",raw,24)==(len(raw),0)*5+(0,),
         "decorator requires dense legacy S0-S5 and no claimed late sections")
    s5n=struct.unpack_from("<H",raw,22)[0]
    need(len(rows)==s5n,"name decision does not cover every physical S5 copy")
    body=b"".join(read.ROW7.pack(e,0,r) for e,r in enumerate(rows))
    new=bytearray(raw)+body
    struct.pack_into("<H",new,30,s5n)
    for i in (8,9,10):
        struct.pack_into("<H",new,4*i,len(new))
    return bytes(new)


def monotone_page(raw, view):
    """Reindex heads into X order before any dependent table is emitted."""
    old=struct.unpack_from("<23H",raw)
    off=old[:22:2]+(len(raw),)
    counts=old[1:22:2]
    bodies=[raw[lo:hi] for lo,hi in zip(off,off[1:])]
    remap={}
    xrows,tags,arms=bytearray(),bytearray(),bytearray()
    pos=0
    for head in sorted(view.heads,key=lambda k:(view.local[k],k)):
        count=1+int(len(view.heads[head])>4)
        remap[head]=pos
        xrows.extend(bodies[0][10*head:10*(head+count)])
        arms.extend(bodies[4][10*head:10*(head+count)])
        if view.local[head][2]:
            tags.extend(struct.pack("<Hb",pos,view.local[head][2]))
        pos+=count
    need(pos==len(view.local),"monotone X relocation lost a continuation")
    s5=bytearray(bodies[5])
    for i,row in enumerate(view.rows):
        for side in (0,1):
            if not row[0]&(0x1000<<side):
                struct.pack_into("<H",s5,14*i+6+side*2,remap[row[4+side]])
    bodies[0],bodies[1],bodies[4],bodies[5]=bytes(xrows),bytes(tags),bytes(arms),bytes(s5)
    need(all(len(x)==hi-lo for x,lo,hi in zip(bodies,off,off[1:])) and len(tags)==3*counts[1],
         "head relocation modified physical section sizes")
    return raw[:46]+b"".join(bodies)


def geometry(phase,graph,layout):
    """Previous semantic compiler plus a revision-local physical S0 ordering."""
    old,binding,decoded=phase.compile_layout(graph,layout,"MIXED")
    pages={p:monotone_page(b,decoded[0][p]) for p,b in old.items()}
    view=phase.rb.image(pages,graph.source,layout)
    need(view[2:4]==decoded[2:4] and view[-1]==decoded[-1],
         "head relocation changed exact typed policies or reciprocal edges")
    new_hash={p:read.sha(b) for p,b in sorted(pages.items())}
    rev=phase.rb.digest(phase.rb.canonical([layout,graph.semantic_sha256,new_hash]))
    binding.update(page_sha256=new_hash,revision_sha256=rev,owners=phase.rb.registry_owners(view,graph.source))
    phase.rb.exact_binding(pages,binding)
    return pages,binding,view


def decorated(phase,old_s8,numeric,graph,source,layout):
    pages,legacy_binding,decoded=geometry(phase,graph,layout)
    addresses=read.claims(source)
    _,street_by_edge=read.street_domain(source)
    named={}
    for p,b in pages.items():
        page=put_names(b,[street_by_edge[e] for e in decoded[4][p].values()])
        updated=[]
        for e,name in decoded[4][p].items():
            rd=street_by_edge[name]
            prefix=read.ROW7.pack(e,0,rd)
            slots=[old_s8.SLOT_OFF,old_s8.SLOT_OFF]
            for side in (0,1):
                item=addresses.get((name,side))
                if item is not None and item["part"]==p:
                    q=item["number"]
                    slots[side]=(q%2,q,q)
            if tuple(slots)!=(old_s8.SLOT_OFF,old_s8.SLOT_OFF):
                updated.extend(old_s8.authored_rows(prefix,slots,numeric,split=True))
        named[p]=old_s8.reframe(page,b"".join(updated))
    checked=read.bind(named,source,layout)
    need(checked["legacy_projection"]==pages and
         checked["source_coverage"]==legacy_binding["source_coverage"],
         "new naming/address fields changed original road body or policy receipt")
    for owner in checked["owners"]:
        prior=decoded[1][owner["edge"],owner["part"]]
        need(all(owner[k]==prior[k] for k in prior),
             "prior reciprocal physical graph differs after S7/S8")
    return checked


def compile_layout(repo,source,layout):
    """Fenced library entry, independent from CLI or stock execution."""
    legacy,s8=helpers(repo)
    graph=legacy.graph(read.geometry_source(source))
    return decorated(legacy,s8,s8.helper(repo,"numeric"),graph,source,layout)


def compare_layouts(all_layouts):
    # A stable logical witness excludes only physical storage identifiers.
    def neutral(x):
        db={(o["edge"],o["part"]):(o["rd"],o["street_id"],o["metric"],o["flags"],
                          tuple(tuple(v["typed_xyz"]) for v in o["ends"])) for o in x["owners"]}
        ad={p["claim"]:{k:v for k,v in p.items() if k not in ("s5_key","ordinal")} for p in x["addresses"]}
        return db,ad,x["denied"],x["veto"],x["source_coverage"]
    values=list(all_layouts.values())
    for v in values[1:]:
        need(neutral(v)==neutral(values[0]),"physical addresses/names changed source semantics")
    for i,v in enumerate(values):
        for u in values[i+1:]:
            need(u["revision_sha256"]!=v["revision_sha256"] and u["edition_sha256"]!=v["edition_sha256"],
                 "requested physical layouts are not distinct")
    return True


def publish_private(out,layouts):
    need(isinstance(out,Path),"use a private output path")
    need(out.name.endswith(SUFFIX) and out.parent.is_dir() and not os.path.lexists(out),
         "fresh held-only output directory is required")
    with TemporaryDirectory(prefix=".road017-stage-",dir=out.parent) as temp:
        stage=Path(temp)/out.name
        stage.mkdir(mode=0o700)
        for name,v in sorted(layouts.items()):
            p=stage/name
            p.mkdir(mode=0o700)
            for part,blob in v["pages_in_order"].items():
                (p/(part+".NON_DRIVABLE.page")).write_bytes(blob)
            (p/"binding.json").write_bytes(read.canonical(v["binding"]))
            recovered=read.open_layout(p,expected_edition=v["edition_sha256"],expected_revision=v["revision_sha256"])
            need(recovered==v,"independently opened private member drift")
        out.mkdir(mode=0o700)
        try:
            os.rename(stage,out)
        except OSError:
            out.rmdir()
            raise


def describe(g):
    pages={p:read.read_page(b) for p,b in g["pages_in_order"].items()}
    return dict(revision_sha256=g["revision_sha256"],edition_sha256=g["edition_sha256"],
         common_prefix_sha256=read.sha(g["common_prefix"]),binding_sha256=read.sha(read.canonical(g["binding"])),
         page_sha256=g["page_sha256"],physical_s5=len(g["owners"]),physical_s4_heads=len(g["heads"]),
         s4_continuation_rows=sum(v.counts[4]-len(v.heads) for v in pages.values()),
         physical_s7=sum(v.counts[7] for v in pages.values()),physical_s8=sum(v.counts[8] for v in pages.values()),
         sections={p:{f"S{k}":read.sha(v.sections[k]) for k in (4,5,7,8)} for p,v in pages.items()},
         unique_reciprocal_pairs=len(g["peers"])//2,denied_local_pairs=len(g["denied"]),
         marker_vetoes_in_physical_copies=len(g["veto"]),addresses=g["addresses"],
         strict_legacy_geometry_projection=True,monotone_X_S0=True)


def result(repo,source,modules,require_complete=False):
    legacy,s8=helpers(repo)
    g=legacy.graph(read.geometry_source(source))
    unresolved=[x["record_id"] for x in g.ledger if not x["status"].endswith("-projected")]
    if require_complete and unresolved:
        return None,None,unresolved
    numeric=s8.helper(repo,"numeric")
    layouts={name:decorated(legacy,s8,numeric,g,source,name) for name in sorted(source["layouts"])}
    compare_layouts(layouts)
    source_sha=read.sha(read.canonical(source))
    witnesses={}
    if source_sha==FIXTURE_SHA:
        from road_controls_017 import offline
        witnesses=offline(source,layouts)
    stock=None
    if modules is not None:
        need(source_sha==FIXTURE_SHA,"native numerical probe accepts only exact reviewed fictional source")
        from road_controls_017 import native
        stock=native(repo,modules,source,layouts,legacy,s8)
    report=dict(schema="omega017-unified-road-receipt-v1",release=read.HOLD,base_commit=read.BASE,
        scope=read.GEOMETRY_SCOPE,source_sha256=source_sha,named_road_count=len(source["streets"]),
        logical_edges=len(g.edges),layout_reports={k:describe(v) for k,v in layouts.items()},
        source_coverage=g.ledger,unresolved_source_ids=unresolved,source_policy_complete=not unresolved,
        controls=witnesses,native=stock,gates_promoted=[],H26_or_original_edited=False,live_provider=False,
        live_atlas=False,full_route_calculation=False,full_MP0_or_ISO_created=False,traffic_permission_proven=False)
    return report,layouts,None


def main(argv=None):
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--repo",required=True,type=Path)
    parser.add_argument("--source",default=FIXTURE,type=Path)
    parser.add_argument("--modules",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--require-complete",action="store_true")
    a=parser.parse_args(argv)
    try:
        source=load_source(a.source)
        stage,layouts,held=result(a.repo,source,a.modules,a.require_complete)
        if held:
            print("held unresolved source records: "+", ".join(held),file=sys.stderr)
            return 3
        if a.output is not None:
            publish_private(a.output,layouts)
        sys.stdout.buffer.write(read.canonical(stage))
        return 0
    except (OSError,ValueError,TypeError,IndexError,KeyError,AttributeError,struct.error,subprocess.SubprocessError) as e:
        print("refused: "+str(e),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
