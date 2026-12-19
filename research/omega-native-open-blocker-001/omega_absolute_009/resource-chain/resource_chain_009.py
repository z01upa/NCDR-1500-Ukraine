"""OMEGA 009: one reproducible NO_GO graph/FEA/address capsule; never media."""
from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256, file_digest
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import stat
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET
from zipfile import ZipFile

BASE = "bb77e78e59eed93179345b1d4cd2a11f5c69a387"
ROOT = Path("research/omega-native-open-blocker-001")
GRAPH = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
SOURCE = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
SOURCE_SIZE = 91_132_112
H26 = "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
MF002 = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
STALE = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
FEA = "26f07286a00963867ea1ed057cc3c73ca1532f47c7c5ea0a9b22136ed78b8119"
FEA_INTERNAL_RECEIPT = "7ba008dec810349ab1a9155248c4692b4cb746f2a608a087db309f26d810c292"
SCHEMA = "omega009-eight-resource-chain-v1"
NOTICE = "BLOCKER 001 / NO_GO"
LEDGER = "RESOURCE-CHAIN-009.json"
HELD = set("CL CT CTY FEA MP0 RD RL RT".split())
ROLES = sorted(HELD | {"IL","IOF","PDX","ZONE.CFG"})
PINS = {
    "omega_absolute_007/graph-atlas/GRAPH-LOD-MF007.json":
         "e6e454bdd0ad7a72c6b00080992e22c55027b4ac442a3ac2dd0bcb1288d1b412",
    "omega_absolute_007/address-navigation/AUTHOR-PDX-S5-FRAGMENT.json":
         "717e3a13b8bc95111daee369217fb095324169d5e3d2805d0247a8d75d46f838",
}
LOD, PDX = PINS
SHARD_ROWS = 4096
CAP = 8 * 2**20
BLOCKED = {
    "IOF": "No accepted author link policy: genuine corpus does not establish full authored intersection semantics.",
    "IL": "No complete author link/write contract; relation and pair selection still unverified.",
    "ZONE.CFG": "Required authored region identity and all live consumers not established.",
    "PDX": "Only a graph-specific physical reference word; category, selector pairs, other row bytes and catalogues not generated.",
}


def need(condition, why):
    if not condition:
        raise ValueError(why)


def canon(x):
    return json.dumps(x, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def obj(x):
    def unique(seeds):
        record = dict(seeds)
        need(len(record) == len(seeds), "duplicate JSON key")
        return record
    return json.loads(x, object_pairs_hook=unique)


def pretty(x):
    return (json.dumps(x, sort_keys=True, ensure_ascii=True, allow_nan=False, indent=2) + "\n").encode("ascii")


def h(x):
    return sha256(x).hexdigest()


def ref(path, raw):
    return {"path":path, "bytes":len(raw), "sha256":h(raw)}


def pin_file(f, sha, cap):
    raw = ordinary(f, cap, nlink=False)
    need(h(raw)==sha, "unexpected SHA-256: " + f.name)
    return raw


def ordinary(path, cap=CAP, nlink=True):
    fd=os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= cap and (not nlink or s.st_nlink==1),
             "invalid member type, aliases or extent: " + path.name)
        b=f.read(cap+1)
        need(len(b)==s.st_size,"member changed while reading")
    return b


def anchors(repo):
    need(repo.is_dir() and not repo.is_symlink(), "need exact full local checkout")
    opts = ["git","-C",str(repo)]
    head = subprocess.check_output(opts+["rev-parse","HEAD"],text=True).strip()
    need(head == BASE,"need the exact OMEGA 008 source commit")
    paths=[str(ROOT/p) for p in ("omega_absolute_005","omega_absolute_006",
          "omega_absolute_007","map_factory_002","h22_process")]
    dirty=subprocess.check_output(opts+["status","--porcelain","--untracked-files=all","--"]+paths)
    need(not dirty,"prior sources and tests must be unchanged")
    return {p:obj(pin_file(repo/ROOT/p,s,CAP)) for p,s in PINS.items()}


def helper(p, name=None):
    spec=spec_from_file_location(name or p.stem,p)
    module=module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


def load(repo, writing):
    d=repo/ROOT
    sys.path[:0]=[str(d/"omega_absolute_006"),str(d/"omega_absolute_007/graph-atlas")]
    rd=helper(d/"omega_absolute_006/registry_readback.py")
    fea=helper(d/"omega_absolute_007/graph-atlas/graph_lod_mf7.py")
    mp=fea.frozen_module(repo,"omega_absolute_005/mp0_full_readback.py")
    writer=helper(d/"omega_absolute_006/map_factory_006.py") if writing else None
    return rd, fea, mp, writer


def source_versions(h26, wanted):
    """Trust only the immutable extract, independently check exact way/node pairs."""
    with h26.open("rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_size == 18_791_506 and
             file_digest(f,"sha256").hexdigest()==H26, "wrong H26 source archive")
        f.seek(0)
        with ZipFile(f) as z:
            entry=z.getinfo("DUAL-SOURCE.osm")
            need(entry.file_size==SOURCE_SIZE,"unexpected XML extent")
            with z.open(entry) as src:
                need(file_digest(src,"sha256").hexdigest()==SOURCE,"wrong source XML")
            with z.open(entry) as src:
                stream=ET.iterparse(src,events=("start","end"))
                event, root=next(stream)
                need(event=="start" and root.tag=="osm" and root.attrib.get("version")=="0.6","wrong OSM root")
                seen={}
                for ev, el in stream:
                    if ev!="end":
                        continue
                    if el.tag=="way":
                        w=int(el.attrib["id"])
                        if w in wanted:
                            v=int(el.attrib["version"])
                            nodes=[int(x.attrib["ref"]) for x in el.findall("nd")]
                            need(v>0 and w not in seen,"source way lacks exact version or duplicates")
                            for i,a,b in wanted[w]:
                                need(0 <= i < len(nodes)-1 and (nodes[i],nodes[i+1])==(a,b),
                                     "source occurrence ordinal or ordered node pair changed")
                            seen[w]=v
                        root.clear()
                    elif el.tag in ("node","relation"):
                        root.clear()
    need(seen.keys()==wanted.keys(),"not all crosswalk ways present in the exact XML")
    return seen


def physical_query(rows, source_identity, graph, physical=None, city=None):
    """Return only the BE32 graph word; no POI, address or permissive selector."""
    need(graph==GRAPH,"different MP0 graph; exact digest required even with identical MP0 body")
    identity=tuple(source_identity)
    need(len(identity)==5 and all(type(x) is int for x in identity) and identity in rows,
         "unreviewed exact ordered source identity")
    rec=rows[identity]
    copies=rec["copies"]
    if physical is None:
        need(len(copies)==1,"reciprocal slots require explicit physical choice")
        choice=copies[0]
    else:
        need(len(physical)==2 and all(type(x) is int for x in physical),"bad typed physical key")
        hits=[row for row in copies if row[:2]==list(physical)]
        need(len(hits)==1,"physical slot is not this source occurrence")
        choice=hits[0]
    p,s,_,rd,actual_city=choice
    need(rd is not None and actual_city in (0,1),"no source-proved S7/RD/CTY membership; no PDX fragment")
    need(city is None or type(city) is int and city==actual_city,"city does not match typed RD/CTY join")
    need(0 <= p < 2**20 and 0 <= s < 4096,"not a BE32 MP0 physical key")
    return pack(">I",p<<12 | s)


def lineage(mp, graph, mf002, h26, rds):
    parsed=mp.parse_wire(graph)
    audit, rebound=mp.audit_rebind(mf002,parsed,graph)
    name="FINAL-CROSSWALK.private.json"
    cross=obj(rebound[name])
    need(cross["summary"]["mp0_sha256"]==GRAPH and cross["summary"]["source_sha256"]==SOURCE,
         "private H26→exact graph rebind failed")
    raw_records=cross["records"]
    wanted={}
    for w,i,a,b,*_ in raw_records:
        wanted.setdefault(w,[]).append((i,a,b))
    versions=source_versions(h26,wanted)
    rows={}
    per_city=Counter()
    per_road=Counter()
    boxes={}
    copy_keys=set()
    ordered=sha256()
    parcels=parsed[0]
    for way, i, a, b, positive, head0, head1, candidates in raw_records:
        identity=(way,versions[way],i,a,b)
        need(identity not in rows and positive is (a < b),"bad typed source occurrence")
        order=[list(parcels[p].position[k]) for p,k in (head0,head1)]
        if not positive:
            order.reverse()
        copies=[]
        for p,k,_,_ in sorted(candidates):
            need((p,k) not in copy_keys,"physical S5 key bound twice")
            copy_keys.add((p,k))
            rd=parcels[p].street.get(k)
            actual_city=None
            if rd is not None:
                need(0<=rd<len(rds),"S7 -> RD out of bounds")
                actual_city=rds[rd][0]
                need(actual_city in (0,1),"RD -> CTY out of bounds")
                per_city[actual_city]+=1
                per_road[rd]+=1
            copies.append([p,k,parcels[p].edge[k][3],rd,actual_city])
        need(len(copies) in (1,2) and len({tuple(row[2:]) for row in copies})==1,
             "serialized copy disagrees in S5 metric or S7 membership")
        road=copies[0][3]
        if road is not None:
            (x,y),(xx,yy)=order
            rect=(min(x,xx),min(y,yy),max(x,xx),max(y,yy))
            if road in boxes:
                o=boxes[road]
                rect=min(rect[0],o[0]),min(rect[1],o[1]),max(rect[2],o[2]),max(rect[3],o[3])
            boxes[road]=rect
        rows[identity]={"source":list(identity),"ordered_xy_sha256":h(canon(order)),"copies":copies}
    need((len(rows),len(copy_keys),sum(per_city.values()),len(per_road))==(114653,116090,44204,2976),
         "wrong complete physical/logical catalogue coverage")
    need(len(boxes)==len(rds) and all(boxes[i]==(r[2],r[3],r[2]+r[4],r[3]+r[5]) for i,r in enumerate(rds)),
         "RD extent disagrees with the physical graph's typed S7 occurrences")
    shards=[]
    buffer=[]
    files={}
    for key,row in sorted(rows.items()):
        raw=canon(row)+b"\n"
        ordered.update(raw)
        buffer.append(raw)
        if len(buffer)==SHARD_ROWS:
            flush(buffer,shards,files)
    if buffer:
        flush(buffer,shards,files)
    controls=check_controls(rows)
    return files, {
        "logical_occurrences":len(rows), "physical_s5":len(copy_keys),
        "physical_s7_rd_cty_links":sum(per_city.values()),
        "distinct_osm_ways":len(versions),"rd_ordinals_touched":len(per_road),
        "all_rd_envelopes_equal_s7_geometry":True,
        "physical_s7_by_city":{str(k):v for k,v in sorted(per_city.items())},
        "reciprocal_pairs":audit["counts"]["reciprocal_pairs"],
        "canonical_rows_sha256":ordered.hexdigest(),
        "rebound_crosswalk_sha256":h(rebound[name]),
        "typed_row_shape_uses_ordered_source_nodes":True,
        "private_shards":shards,"negative_and_positive_reference_checks":controls,
    }


def flush(pieces, shards, collected):
    path=f"private/S5-KEYS-{len(shards):03d}.NON_DRIVABLE.jsonl"
    raw=b"".join(pieces)
    need(len(raw)<=CAP,"unbounded key shard")
    collected[path]=raw
    shards.append(dict(ref(path,raw),rows=len(pieces)))
    pieces.clear()


def rejects(f):
    try:
        f()
    except ValueError:
        return True
    raise ValueError("negative control should have rejected")


def check_controls(rows):
    singles={}
    reciprocal=None
    absent=None
    for identity,row in sorted(rows.items()):
        p,k,_,rd,city = row["copies"][0]
        if rd is None and len(row["copies"])==1 and absent is None:
            absent=identity
        elif rd is not None and len(row["copies"])==1:
            singles.setdefault(city,identity)
        elif rd is not None and len(row["copies"])==2 and reciprocal is None:
            reciprocal=identity
    need(set(singles)=={0,1} and reciprocal and absent, "need original road membership controls")
    choice=[x[:2] for x in rows[reciprocal]["copies"]]
    fa,fb=[physical_query(rows,reciprocal,GRAPH,xy) for xy in choice]
    need(fa!=fb,"collapsed reciprocal physical keys")
    return {
        "same_road_reciprocals_distinct":True,
        "both_city_memberships_valid":[h(physical_query(rows,singles[i],GRAPH,city=i)) for i in (0,1)],
        "untyped_reciprocal_rejected":rejects(lambda:physical_query(rows,reciprocal,GRAPH)),
        "equal_body_but_old_mp0_rejected":rejects(lambda:physical_query(rows,singles[0],STALE)),
        "other_source_physical_slot_rejected":rejects(lambda:physical_query(rows,singles[0],GRAPH,choice[0])),
        "wrong_cty_domain_rejected":rejects(lambda:physical_query(rows,singles[1],GRAPH,city=0)),
        "unproven_membership_rejected":rejects(lambda:physical_query(rows,absent,GRAPH)),
        "old_osm_way_version_rejected":rejects(lambda:physical_query(rows,(*singles[0][:1],0,*singles[0][2:]),GRAPH)),
        "full_pdx_emitted":False,
    }

def held_name(k):
    return "held/"+k+".NON_DRIVABLE.lab"


def lod_contract(doc):
    return {k: v for k, v in doc.items() if k not in {"tests","structured_negative","reproducibility"}}


def fea_pair(fea, path, pinned):
    want={fea.HELD_MP0,fea.HELD_FEA,fea.PROOF}
    need(path.is_dir() and not path.is_symlink() and {p.name for p in path.iterdir()}==want,
         "wrong or extra 007 FEA pair members")
    r=ordinary(path/fea.PROOF)
    mp0, body = (ordinary(path/k) for k in (fea.HELD_MP0,fea.HELD_FEA))
    need(h(r)==FEA_INTERNAL_RECEIPT and obj(r)==lod_contract(pinned) and h(mp0)==GRAPH and h(body)==FEA and not any(body[:88]),
         "wrong exact disabled 007 graph, policy or FEA bytes")
    return mp0,body,r


def same_baseline(mp, mf002, data):
    old_manifest, meta,*_=mp.archive_inputs(mf002)
    with ZipFile(mf002) as z:
        old_mp=z.read(mp.ZIP_ROOT+old_manifest["resources"]["MP0"]["file"])
    new=data["MP0"]
    need(h(old_mp)==STALE and h(new)==GRAPH and new[:64]==old_mp[:64] and new[69:]==old_mp[69:]
         and new[64:69]==b"4.4.3" and not any(new[48:64]) and not any(old_mp[64:69]),
         "exact MP0 lineage/token/body scope differs")
    need(h(data["FEA"])==FEA and not any(data["FEA"][:88]),"wrong FEA variant")
    for k in HELD-{"MP0","FEA"}:
        need(meta[k]=={"bytes":len(data[k]),"sha256":h(data[k])},
             "graph-bound address bytes changed: "+k)
    return meta["FEA"]["sha256"]


def ledger_roles(data, address, anchor):
    links={
        "CL":["CTY:city_ordinal_and_label","RT:city_root"],
        "CT":["CL:city_candidate_range"],
        "CTY":["CL:author_city_namespace"],
        "FEA":["MP0:exact_typed_same_source_LOD_and_L0_graph_selector"],
        "MP0":["RD:S7_owner","private:complete_ordered_typed_S5_keys"],
        "RD":["CTY:city_ordinal","MP0:extents_from_S7_membership"],
        "RL":["RD:street_identity"],
        "RT":["RL:street_candidate_range"],
        "PDX":["MP0:detached_BE32_S5_fragment","RD:S7_owner","CTY:proven_city_domain"],
    }
    out={}
    for k in ROLES:
        f=ref(held_name(k),data[k]) if k in data else None
        out[k]={
            "state":"held_lab_binary" if f is not None else (
                "partial_evidence_only" if k=="PDX" else "not_emitted"),
            "artifact":f,
            "graph_mp0_sha256":GRAPH,
            "ordered_source_scope_sha256":SOURCE,
            "native_accepted":False,
            "verified_joins":links.get(k,[]),
            "known_boundary":BLOCKED.get(k, "Only exact disabled host scope; no live provider/addresses/graphics."),
        }
    need(anchor["held_mp0_sha256"]==GRAPH and anchor["source_osm_sha256"]==SOURCE
         and anchor["cty_physical_sha256"]==h(data["CTY"]) and anchor["rd_logical_sha256"]==h(data["RD"])
         and anchor["full_pdx"] is False and address["city_ordinals_checked"]==2,
         "separated PDX proof does not share the exact graph and city/street scopes")
    out["PDX"]["detached_proof_sha256"]=PINS[PDX]
    for k,row in out.items():
        row["dependency_scope_sha256"]=h(canon((GRAPH,SOURCE,k,row)))
    return out


def evaluate(repo, h26, mf002, data, lodraw, helpers, pins):
    reader, fea, mp, _=helpers
    need(data.keys()==HELD,"exact 8 held laboratory files required")
    old_fea=same_baseline(mp,mf002,data)
    _, rds, address=reader.address(repo,data)
    proof_lod=obj(lodraw)
    need(h(lodraw)==FEA_INTERNAL_RECEIPT and proof_lod==lod_contract(pins[LOD]) and proof_lod["immutable_binding"]["unchanged_candidate_sha256"]==GRAPH
         and proof_lod["source_osm_sha256"]==SOURCE and proof_lod["live_provider_or_frame"] is False
         and proof_lod["artifacts"][fea.HELD_FEA]["sha256"]==FEA
         and proof_lod["artifacts"][fea.HELD_FEA]["bytes"]==len(data["FEA"]),
         "FEA selected from the wrong graph lineage")
    private, binding=lineage(mp,data["MP0"],mf002,h26,rds)
    roles=ledger_roles(data,address,pins[PDX])
    files={held_name(k):v for k,v in data.items()}
    files.update(private,**{"proof/GRAPH-DISPLAY-RECEIPT.json":lodraw})
    manifest={
        "schema":SCHEMA,"base_commit":BASE,"release":"NO_GO","status":NOTICE,
        "profile":"exact_held_h26_plus_007_fea_private_reference_index",
        "graph_mp0_sha256":GRAPH,"source_osm_sha256":SOURCE,
        "input_archive_sha256":{"source_h26":H26,"held_mf002":MF002},
        "roles":roles,"held_roles":len(data),"held_bytes":sum(map(len,data.values())),
        "source_and_physical_s5_scope":binding,
        "search":address,
        "selected_fea":{
            "sha256":FEA,"comparison_fea_archive_sha256_not_emitted":old_fea,
            "independent_prior_pinned_receipt_sha256":PINS[LOD],
            "receipt":ref("proof/GRAPH-DISPLAY-RECEIPT.json",lodraw),
            "decoded_strokes":proof_lod["independent_fea_wire"]["decoded_directed_strokes"],
            "decoded_records":proof_lod["independent_fea_wire"]["checked_records"],
            "same_mp0":True,"blank_header":True,"native_frame":False,
        },
        "emitted_full_pdx":False,"native_system_initiated":False,
        "roads_access_turns_or_route_admitted":False,
        "production_media":False,"manifest_is_not_iso":True,
        "layout_inventory":[ref(k,files[k]) for k in sorted(files)],
    }
    manifest["same_transaction_sha256"]=h(canon(manifest))
    return manifest,files


def exact_read(root, expected):
    st=root.lstat()
    need(stat.S_ISDIR(st.st_mode) and root.name.endswith(".NON_DRIVABLE"),"not an exact disabled real directory")
    dirs={Path(n).parent.as_posix() for n in expected}-{'.'}
    files={}
    seen={(st.st_dev,st.st_ino)}
    actual_dirs=set()
    for f in root.rglob("*"):
        p=f.relative_to(root).as_posix()
        q=f.lstat()
        key=(q.st_dev,q.st_ino)
        need(key not in seen,"aliased file or directory")
        seen.add(key)
        if stat.S_ISDIR(q.st_mode):
            need(p in dirs,"unexpected directory")
            actual_dirs.add(p)
        else:
            need(p in expected and stat.S_ISREG(q.st_mode) and q.st_nlink==1,
                 "unexpected, aliased or non-regular payload: "+p)
            files[p]=ordinary(f)
    need(files.keys()==expected and dirs==actual_dirs, "missing exact artifact set")
    return files, seen


def prepare(repo,h26,mf002,helpers,proofs,featmp,provided):
    _, fea, _, writer=helpers
    if provided is None:
        fea.build(repo,h26,mf002,output=featmp)
    else:
        featmp=provided
    graph, geo, lodraw=fea_pair(fea,featmp,proofs[LOD])
    _, held, _=writer.held_source(repo,mf002)
    return dict(held,MP0=graph,FEA=geo),lodraw


def build(repo, h26_zip, mf002_zip, output, fea_pair=None):
    proofs=anchors(repo)
    helpers=load(repo,True)
    with TemporaryDirectory(prefix="omega009-eight-resource-") as td:
        data,lodraw=prepare(repo,h26_zip,mf002_zip,helpers,proofs,Path(td)/"PAIR.NON_DRIVABLE",fea_pair)
        manifest,files=evaluate(repo,h26_zip,mf002_zip,data,lodraw,helpers,proofs)
        files[LEDGER]=pretty(manifest)
        helpers[3].write(output,files)
        staged,_=exact_read(output,set(files))
        need(staged==files,"post-commit staging verification did not match")
    return manifest


def verify(repo,h26_zip,mf002_zip,output,second=None):
    proofs=anchors(repo)
    helpers=load(repo,False)
    a=obj(ordinary(output/LEDGER))
    need(a["schema"]==SCHEMA and a["status"]==NOTICE and a["graph_mp0_sha256"]==GRAPH
         and set(a["roles"])==set(ROLES),"unsupported or cross-profile manifest")
    keys=set(held_name(k) for k in HELD)|{LEDGER,"proof/GRAPH-DISPLAY-RECEIPT.json"}
    keys|={f"private/S5-KEYS-{n:03d}.NON_DRIVABLE.jsonl" for n in range((114653+SHARD_ROWS-1)//SHARD_ROWS)}
    actual, identities=exact_read(output,keys)
    if second is not None:
        other, other_ids=exact_read(second,keys)
        need(actual==other and not identities & other_ids,"not two byte-identical unaliased capsules")
    data={k:actual[held_name(k)] for k in HELD}
    lodraw=actual["proof/GRAPH-DISPLAY-RECEIPT.json"]
    wanted, regenerated=evaluate(repo,h26_zip,mf002_zip,data,lodraw,helpers,proofs)
    regenerated[LEDGER]=pretty(wanted)
    need(regenerated==actual,"exact source, wire, graph, address or private key shard does not reproduce")
    f=helpers[1]
    with TemporaryDirectory(prefix="omega009-reopen-fea-") as temp:
        pair=Path(temp)/"DETACHED.NON_DRIVABLE"
        pair.mkdir(mode=0o700)
        for k,value in ((f.HELD_FEA,data["FEA"]),(f.HELD_MP0,data["MP0"]),(f.PROOF,lodraw)):
            (pair/k).write_bytes(value)
        ro=f.reopen(repo,h26_zip,mf002_zip,pair)
    return {
        "schema":"omega009-independent-eight-resource-readback-v1",
        "release":"NO_GO","graph_mp0_sha256":GRAPH,
        "source_osm_sha256":SOURCE,"ledger_sha256":h(actual[LEDGER]),
        "complete_private_exact_tree_compared":True,
        "two_distinct_clean_trees_byte_identical":second is not None,
        "held_roles":len(data),"file_count":len(actual),
        "verified_physical_s5":wanted["source_and_physical_s5_scope"]["physical_s5"],
        "verified_s7_rd_cty":wanted["source_and_physical_s5_scope"]["physical_s7_rd_cty_links"],
        "verified_lod_strokes":ro["readback_strokes"],
        "independent_lod_rectangle_and_binary_check":ro["independent_rectangle_and_binary_readback"],
        "uses_writer":False,"iso_created":False,"stock_frame_or_route":False,
    }


def main():
    p=argparse.ArgumentParser(description=__doc__)
    s=p.add_subparsers(dest="operation",required=True)
    for op in ("build","verify"):
        a=s.add_parser(op)
        for name in ("repo","h26-zip","mf002-zip","output"):
            a.add_argument("--"+name,type=Path,required=True)
        a.add_argument("--fea-pair" if op=="build" else "--second",type=Path)
    argv=vars(p.parse_args())
    op=argv.pop("operation")
    try:
        doc=(build if op=="build" else verify)(**argv)
    except (OSError,ValueError,KeyError,TypeError,subprocess.CalledProcessError) as exc:
        p.exit(2,"BLOCKED (NO_GO): "+str(exc)+"\n")
    sys.stdout.buffer.write(pretty(doc))


if __name__=="__main__":
    main()
