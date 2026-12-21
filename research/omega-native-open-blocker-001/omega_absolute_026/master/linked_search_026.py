"""Compile a detached bilingual-source/historic-author search linkage; ask an exact city/street
question of its physical CT/CL/RT/RL search records and resolve S7→actual local geometry slots.
Requires private pinned O25 geometry views and authorized authored H26 transaction. No house S8.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import format_factory_026 as fac

BODIES="civic.NON_DRIVABLE"
LINK="LINK-026.json"
MEMBERS={"S7.fragment","CT.fragment","CL.fragment","RT.fragment","RL.fragment","BOUND-RESOURCE.json"}
def wire(cmd,geo,old,fields,archive,out):
    p=subprocess.run([sys.executable,"-B",str(fac.LANES/"resources/wire_binding_026.py"),cmd,*map(str,(geo,old,fields,archive,out))],
                     capture_output=True,env=dict(os.environ,OMEGA026_BASE=str(fac.BASE),PYTHONDONTWRITEBYTECODE="1"))
    if p.returncode:raise ValueError("historical binding failed: "+p.stderr.decode(errors="replace")[-500:])
    return json.loads(p.stdout)
def linked_manifest(d,identity):
    d=Path(d);folder=d/BODIES
    fac.expect(not folder.is_symlink() and folder.is_dir() and set(p.name for p in folder.iterdir())==MEMBERS and
               {p.name for p in d.iterdir()}-{fac.FILES}=={LINK,BODIES},"wrong historical edition inventory")
    files={LINK:d/LINK,**{BODIES+"/"+n:folder/n for n in MEMBERS}}
    fac.expect(all(p.is_file() and not p.is_symlink() for p in files.values()),"unsafe or missing body")
    return {"schema":"ncdr.offline-edition/1","edition":"lab026-bound-"+identity,"kind":"authored-lab",
            "files":[dict(key=fac.artifact_key(n),path=n,size=p.stat().st_size,sha256=fac.filehash(p)) for n,p in sorted(files.items())]}

@contextmanager
def joined_input(geo,original,pin):
    orig=fac.safe_output(original)
    read=fac.open_generation(geo,orig,pin)
    with TemporaryDirectory(prefix="linked-input-") as t:
        view=Path(t);m=fac.edition(orig,read["source"],read["crosscheck"]["way"])
        fac.verify_catalog(orig,pin,m,view)
        yield read,view

def link_control(read,old,archive):
    return dict(schema="omega026-historical-search-link/v1",parent_edition_sha256=read["edition_sha256"],
                parent_strokes_sha256=read["crosscheck"]["graphic_physical_join"]["wire_sha256"],
                geometry_sha256=read["source"]["geometry_db_sha256"],old_geometry_sha256=fac.filehash(old),
                transaction_sha256=fac.filehash(archive),new_binding_recipe=fac.filehash(fac.LANES/"resources/wire_binding_026.py"),
                link_recipe=fac.filehash(__file__),way=read["crosscheck"]["way"],
                attribution="© OpenStreetMap contributors; ODbL 1.0",guard=fac.gateguard())
def checked_view(m,root,pin,dir_out):
    ep=root/fac.FILES
    fac.expect(ep.is_file() and not ep.is_symlink() and fac.filehash(ep)==pin,"wrong supplied historical edition SHA")
    check=fac.verify_catalog(root,pin,linked_manifest(root,m["parent_edition_sha256"][:24]),dir_out)
    fac.expect((dir_out/LINK).read_bytes()==fac.canonical(m),"foreign parent, historical transaction or recipe")
    return check

def lookup(body,fields,strokes,city,street):
    # Bodies have already been source-qualified. Independently follow their actual
    # trie-selected ordinals. Retain duplicate logical references as separate hits.
    sys.path.insert(0,str(fac.LANES/"resources"))
    try:
        import resource_terms_026 as terms
        os.environ.setdefault("OMEGA026_BASE",str(fac.BASE));_,r=terms.helpers()
    finally:sys.path.pop(0)
    rd=lambda name:(body/(name+".fragment")).read_bytes()
    def wrd(v):
        b=v.encode("ascii")
        fac.expect(0<len(b)<=45 and b==b.upper() and all(32<=ch<127 for ch in b),"use exact uppercase historical ASCII spelling")
        return b
    city,street=wrd(city),wrd(street)
    cls=list(struct.iter_unpack("<I36sI",rd("CL")))
    citynames=tuple(e[1].split(b"\0",1)[0] for e in cls)
    cityhits=r.lookup(r.trie_read(rd("CT"),citynames),citynames,city,exact=True)
    rtb=rd("RT");rl=list(struct.iter_unpack("<I3x46s8x",rd("RL")))
    s7=list(struct.iter_unpack("<HBI",rd("S7"))); doc=json.loads((fields/"BUILD.json").read_bytes())
    stroke_bindings={key:(cell,pos) for cell,pos,key in (json.loads(x) for x in (strokes/"bindings.jsonl").read_bytes().splitlines())}
    hits=[]
    for cityhit in cityhits:
        city_ordinal,_,offset=cls[cityhit];lo,hi,count=struct.unpack_from("<III",rtb,offset)
        names=tuple(n.split(b"\0",1)[0] for _,n in rl[lo:hi+1]);nodes=r.trie_read(rtb[offset+12:offset+12+14*count],names)
        for street_hit in r.lookup(nodes,names,street,exact=True):
            owner=rl[lo+street_hit][0];slots=[i for i,mode,rr in s7 if rr==owner]
            fac.expect(all(0<=i<len(doc["edges"]) for i in slots),"foreign S7 slot")
            bindings=[(i,*stroke_bindings[doc["edges"][i]["key"]]) for i in slots]
            fac.expect(len(set(bindings))==len(bindings),"duplicate graphics join")
            hits.append({"historical_cty_slot":city_ordinal,"historical_rd_slot":owner,"s7_current_slots":len(slots),
                         "distinct_graphic_cells":len(set(c for _,c,_ in bindings)),"s7_to_type20_sha256":fac.digest(fac.canonical(bindings))})
    return {"exact_city_hits":len(cityhits),"city_with_street_hits":len(hits),"hits":hits,
            "house_target":False,"vehicle_access":False,"native_search":False,"scope":"detached historic author spellings only"}
def build(geo,old,parent,archive,out,parent_pin):
    out=fac.safe_output(out)
    fac.expect(not os.path.lexists(out),"refuse overwrite")
    with joined_input(geo,parent,parent_pin) as (rp,pv),TemporaryDirectory(dir=out.parent,prefix=".histbuild-") as t:
        p=Path(t)/"new.NON_DRIVABLE";p.mkdir()
        fields=pv/fac.DOMAINS["geometry"];strokes=pv/fac.DOMAINS["navigation"]
        wire("build",geo,old,fields,archive,p/BODIES)
        m=link_control(rp,old,archive);(p/LINK).write_bytes(fac.canonical(m))
        (p/fac.FILES).write_bytes(fac.canonical(linked_manifest(p,parent_pin[:24])));pin=fac.filehash(p/fac.FILES)
        view=Path(t)/"read";view.mkdir();audit=checked_view(m,p,pin,view)
        verify=wire("verify",geo,old,fields,archive,view/BODIES)
        fac.rename_new(p,out)
    return {"parent_edition_sha256":parent_pin,"edition_sha256":pin,"readback":audit,"binding":verify}
def query(geo,old,parent,archive,linked,parent_pin,pin,city,street):
    linked=fac.safe_output(linked)
    with joined_input(geo,parent,parent_pin) as (rp,pv),TemporaryDirectory(prefix="histreader-") as tt:
        t=Path(tt);fields=pv/fac.DOMAINS["geometry"]
        m=link_control(rp,old,archive);audit=checked_view(m,linked,pin,t)
        wire("verify",geo,old,fields,archive,t/BODIES)
        return {"edition_sha256":pin,"parent_edition_sha256":parent_pin,
                "requested":{"city":city,"street":street},"readback":audit,
                "result":lookup(t/BODIES,fields,pv/fac.DOMAINS["navigation"],city,street),"guard":fac.gateguard()}
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="cmd",required=True)
    for action in ("historical-bind","historical-query"):
        a=sub.add_parser(action)
        for k in ("geometry","historical_geometry","parent_generation","archive","linked_generation"):a.add_argument(k,type=Path)
        a.add_argument("--parent-sha256",required=True)
        if action=="historical-query":
            for k in ("edition-sha256","city","street"):a.add_argument("--"+k,required=True)
    a=p.parse_args();args=(a.geometry,a.historical_geometry,a.parent_generation,a.archive,a.linked_generation,a.parent_sha256)
    r=build(*args) if a.cmd=="historical-bind" else query(*args,a.edition_sha256,a.city,a.street)
    print(json.dumps(r,sort_keys=True,ensure_ascii=False))
if __name__=="__main__":
    try: main()
    except (ValueError,KeyError,RuntimeError,OSError) as exc:sys.exit("REFUSED: "+str(exc))
