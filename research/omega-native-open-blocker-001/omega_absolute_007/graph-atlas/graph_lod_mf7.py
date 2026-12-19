"""Bind the frozen complete OMEGA 005 MP0 to an offline OSM-typed FEA display profile."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from hashlib import sha256
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from graph_lod_verify_mf7 import verify


BASE="2875b66de35029b05fa3d7714e6a9797087bbc90"
STAGE=Path("research/omega-native-open-blocker-001")
SOURCE_SHA="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
SOURCE_SIZE=91_132_112
H26_ZIP_SHA="a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
H26_SIZE=18_791_506
IR_LOGICAL="ab34c6ad51395a4c66c099aba02e3c5a2459dcfd456ff1444c2a2c991914eb61"
IR_COUNTS=(114_653,116_090,44_204)
HELD_MP0="GEO-BASIS.NON_DRIVABLE.mp0lab"
HELD_FEA="GRAPH-DISPLAY.NON_DRIVABLE.fealab"
PROOF="GRAPH-DISPLAY-RECEIPT.json"
SUPPORT={
    "omega_absolute_006/road_ir_mf6.py":"a18e04e5057d6388dbc470b7d4ef64594a33f79a5b4b3ea6f5b7a09d6939073a",
    "omega_absolute_006/road_ir_readback_mf6.py":"b65eef5491e73c7aa6ab7e28bc0f79a04f44a8d78d90abf654ca53ee488467eb",
    "omega_absolute_006/fea_tiles_mf6.py":"26ee8d49c8481c05d7709e4eef723e62944071f02c6f34b729be26c9567b08aa",
    "omega_absolute_006/fea_verify_mf6.py":"8873fa12f05af1690636dded50286e5908ef84f1782ae00aba1bdca67b86c75a",
    "omega_absolute_005/mp0_full_candidate.py":"ba25ae1fd1ffcca21d65e5d9352c8e9fa3042c957b8d3893443f6fc26ab7d026",
    "omega_absolute_005/mp0_full_readback.py":"789cb372498d32c882e79f2c397754ef1838afc3286350e1f1ac6d76a191fab0",
}
PITCH=((16000,8000),(20000,15000),(100000,75000),(400000,200000))
KEYS=((50,100,200,500),(1000,2000,5000),(10000,20000),(50000,100000,200000,500000))
CLASSES={"motorway","motorway_link","trunk","trunk_link","primary","primary_link","secondary",
         "secondary_link","tertiary","tertiary_link","unclassified","residential","living_street",
         "service","road"}
PROFILE_STYLE=(
    {(258,1),(514,3),(768,7),(769,7),(1024,7),(1025,7)},
    {(768,1),(769,1),(1024,2),(1024,3),(1025,2),(1025,3)},
    {(1024,2),(1024,3),(1025,3)},
)
DEFAULT_POLICY={
    "schema":"omega007-explicit-host-visual-road-profile-v1","max_chain_edges":32,
    "coarsest_visible_level":{"motorway":3,"motorway_link":2,"trunk":3,"trunk_link":2,
                              "primary":3,"primary_link":2,"secondary":2,"secondary_link":1,
                              "tertiary":1,"tertiary_link":1,"unclassified":0,"residential":0,
                              "living_street":0,"service":0,"road":0},
    "style_by_level":[[1025,7],[1025,3],[1025,3]],"seam_owner":"east_north_lab_only",
    "role":"offline_preview_not_navteq_classification"
}


def h(b):
    return sha256(b).hexdigest()


def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def frozen_module(repo, rel):
    path=repo/STAGE/rel
    need(h(path.read_bytes())==SUPPORT[rel],"drift in pinned support file "+rel)
    name="_mf7_lod_"+path.stem
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec)
    sys.modules[name]=mod
    spec.loader.exec_module(mod)
    return mod


def check_policy(policy):
    need(type(policy) is dict and set(policy)==set(DEFAULT_POLICY) and
         policy["schema"]==DEFAULT_POLICY["schema"] and policy["role"]==DEFAULT_POLICY["role"] and
         policy["seam_owner"]==DEFAULT_POLICY["seam_owner"],"wrong visual profile schema or scope")
    levels=policy["coarsest_visible_level"]
    need(type(levels) is dict and levels.keys()==CLASSES and
         all(type(n) is int and 0<=n<=3 for n in levels.values()),"declare all source highway classes")
    need(type(policy["max_chain_edges"]) is int and 1<=policy["max_chain_edges"]<=128,
         "unsupported chain cap")
    styles=policy["style_by_level"]
    need(type(styles) is list and len(styles)==3 and all(type(s) is list and len(s)==2 and
         all(type(x) is int for x in s) and tuple(s) in allowed for s,allowed in zip(styles,PROFILE_STYLE)),
         "palette/mask outside the previous read-only observations")
    return policy


def points_in_bounds(p):
    return type(p) is tuple and len(p)==2 and all(type(v) is int for v in p) and \
           -17_999_999<=p[0]<=17_999_999 and -9_000_000<=p[1]<=9_000_000


def source_ir(repo,path,mp_read,temp):
    raw,_=mp_read.regular(path,H26_SIZE)
    need(h(raw)==H26_ZIP_SHA,"expected the exact pinned OSM source archive")
    with ZipFile(BytesIO(raw)) as z:
        info=z.getinfo("DUAL-SOURCE.osm")
        need(info.file_size==SOURCE_SIZE and not stat.S_ISLNK(info.external_attr >> 16),
             "unexpected exact source extent")
        data=z.read(info)
    need(h(data)==SOURCE_SHA,"H26 XML member drift")
    xml=temp/"DUAL-SOURCE.osm"
    with xml.open("xb") as f:
        f.write(data)
    del raw,data
    helper=frozen_module(repo,"omega_absolute_006/road_ir_mf6.py")
    directory=temp/"SOURCE.NON_DRIVABLE"
    ir=helper.compile_graph(xml,directory,SOURCE_SHA)
    need(ir["logical_sha256"]==IR_LOGICAL and ir["geometry_counts"]["two_typed_endpoints"]==IR_COUNTS[0],
         "exact independently published source IR no longer reproduces")
    return directory,ir


def bind_graph(mp_reader, mp0, mf002_zip, source_directory):
    """Tie one logical OSM occurrence to its checked real source coordinates and all physical S5 copies."""
    parsed=mp_reader.parse_wire(mp0)
    bind,_=mp_reader.audit_rebind(mf002_zip,parsed,mp0)
    _,_,raw,_,_,_=mp_reader.archive_inputs(mf002_zip)
    cross=mp_reader.json_strict(raw)["records"]
    need(h(mp_reader.canon(cross))==mp_reader.RECORDS,"crosswalk binding reversed or malformed")
    parcels=parsed[0]
    path=source_directory/"ROAD-IR.NON_DRIVABLE.sqlite"
    need(path.is_file() and not path.is_symlink(),"missing exact source index")
    edges={}
    by_node={}
    classes=Counter()
    degree=Counter()
    protects=set()
    id_map={}
    glue=sha256()
    rawcopies=Counter()
    lots=Counter()
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        for a,b in db.execute("SELECT a,b FROM e"):
            degree.update((a,b))
        protects.update(r[0] for r in db.execute("SELECT id FROM n WHERE control=1 UNION SELECT ref FROM member WHERE kind='node'"))
        n_exact=db.execute("SELECT count(*) FROM e WHERE geometry='two_typed_endpoints'").fetchone()[0]
        for way,i,a,b,forward,head0,head1,copies in cross:
            row=db.execute(
                 """SELECT w.ver,w.class,e.geometry,e.a,e.b,a.x,a.y,b.x,b.y
                    FROM e JOIN w ON w.id=e.w JOIN n a ON a.id=e.a JOIN n b ON b.id=e.b
                    WHERE e.w=? AND e.i=?""",(way,i)).fetchone()
            need(row is not None and row[2:5]==("two_typed_endpoints",a,b)
                 and forward is (a<b) and row[0]>0 and row[1] in CLASSES,
                 "source occurrence (including direction/type) disagrees with complete MP0")
            points=tuple((v//100 + (v%100>50 or (v%100==50 and v//100%2==1))) for v in row[5:])
            p0,p1=points[:2],points[2:]
            need(points_in_bounds(p0) and points_in_bounds(p1) and p0!=p1,"unexpected geographic bounds/degenerate MP0 geometry")
            k=way,row[0],i
            need(k not in edges, "duplicate canonical road compiler key")
            expected=tuple(((n,xy),tuple(hd)) for (n,xy),hd in
                           zip(sorted(((a,p0),(b,p1))),(head0,head1),strict=True))
            for ((sid,xy), (p,j)) in expected:
                need(parcels[p].position[j]==xy and by_node.setdefault(sid,xy)==xy and
                     id_map.setdefault(sid,(p,j))==(p,j),"correct typed S4 source anchor missing")
                lots[(p,j)]+=1
            rds={parcels[p].street.get(j) for p,j,*_ in copies}
            need(len(rds)==1,"reciprocal RD conflict")
            rd=rds.pop()
            for p,j,*_ in copies:
                rawcopies[(p,j)]+=1
            edges[k]=(a,b,p0,p1,row[1],rd)
            classes[row[1]]+=1
            glue.update(canonical((k,a,b,expected,copies,rd))+b"\n")
    counts=bind["counts"]
    need(n_exact==len(edges)==counts["logical_s5"]==IR_COUNTS[0] and
         len(rawcopies)==counts["physical_s5"]==IR_COUNTS[1] and
         max(rawcopies.values())==1 and counts["physical_s7"]==IR_COUNTS[2],
         "preserved physical/logical graph count mismatch")
    need(len(set(id_map.values()))==len(by_node)==counts["source_heads"],"typed node passed through coordinate alias")
    collisions=Counter(by_node.values())
    proof={"unchanged_candidate_sha256":h(mp0),"unchanged_body_sha256":h(mp0[94:]),
           "immutable_counts":counts,"source_classes":dict(sorted(classes.items())),
           "typed_provenance_sha256":glue.hexdigest(),"physical_s5_fingerprint":mp_reader.S5_WORDS,
           "crosswalk_archive_sha256":h(raw),"distinct_typed_source_heads_same_wire_xy":sum(v for v in collisions.values() if v>1),
           "coordinate_only_graph_joins_created":0,"frozen_rd_and_s7_unchanged":True}
    return edges,degree,protects,proof


def palette_visibility(keys, styles):
    return [dict(level=level, routed_scale_keys=list(keys[level]), visible_scale_keys=[
                 key for i,key in enumerate(keys[level]) if styles[level-1][1]&(1<<i)])
            for level in (1,2,3)]


def plan(edges,degree,protected,policy):
    """Partition visible logical occurrences into exact typed same-way chains.

    Geometry always runs in original OSM direction. A merged line never
    becomes an encoded road: physical S5/S7 only exist in the unchanged MP0.
    """
    check_policy(policy)
    need(bool(edges),"no source occurrences")
    xy=[p for e in edges.values() for p in e[2:4]]
    need(all(points_in_bounds(p) for p in xy),"extent outside bounded FEA integer domain")
    w=min(p[0] for p in xy)-7; e=max(p[0] for p in xy)
    s=min(p[1] for p in xy)-7; n=max(p[1] for p in xy)
    grids=[[w,s,x,y,1+(e-w)//x,1+(n-s)//y] for x,y in PITCH]
    keys=[list(x) for x in KEYS]
    admitted=policy["coarsest_visible_level"]
    layers=[[]]
    summaries={}
    sorted_keys=sorted(edges)
    for l in (1,2,3):
        ready=[]
        chain=[]
        reasons=Counter()
        cls=Counter()
        subtype,mask=policy["style_by_level"][l-1]
        def flush():
            if chain:
                way,ver,i=chain[0]
                cut=f"{way}:{ver}:{i}:{len(chain)}"
                ch=(edges[chain[0]][2],*(edges[k][3] for k in chain))
                ready.append(dict(id=cut,kind="line190",subtype=subtype,mask=mask,parts=[ch]))
                chain.clear()

        for k in sorted_keys:
            q=edges[k]
            need(q[4] in admitted,"source class not covered")
            if admitted[q[4]]<l:
                continue
            cls[q[4]]+=1
            if chain:
                p=edges[chain[-1]]
                if chain[-1][:2]!=k[:2]:
                    reason="new_typed_way"
                elif chain[-1][2]+1!=k[2] or p[1]!=q[0]:
                    reason="occurrence_gap_or_typed_endpoint_change"
                elif p[3]!=q[2]:
                    raise ValueError("same typed source node cannot move across same-revision edge records")
                elif degree[p[1]]!=2:
                    reason="other_source_incidence"
                elif p[1] in protected:
                    reason="protected_source_node_or_turn"
                elif p[4:]!=q[4:]:
                    reason="source_class_or_rd_boundary"
                elif len(chain)>=policy["max_chain_edges"]:
                    reason="bounded_chain_size"
                else:
                    reason=None
                if reason is not None:
                    reasons[reason]+=1
                    flush()
            chain.append(k)
        flush()
        need(ready, "explicit policy produced empty coarse lane")
        layers.append(ready)
        summaries[str(l)]={"source_class_occurrences":dict(sorted(cls.items())),
                           "source_occurrences":sum(cls.values()),"render_chains":len(ready),
                           "typed_chain_break_reasons":dict(sorted(reasons.items()))}
    return {"grids":grids,"keys":keys,"layers":layers},summaries


def atomic_output(repo, output, artifacts):
    # Reuse the verified no-replace primitive while keeping the older entire checkout read-only.
    helper=repo/STAGE/"omega_absolute_006/map_factory_006.py"
    need(h(helper.read_bytes())==
         "ef7b1ad3aa6172cae8d6153a757c462af3efa4bc09356e5e1b9cca5a1a8418ad",
         "wrong atomic output helper")
    sys.path.insert(0,str(helper.parent))
    try:
        import map_factory_006
        need(Path(map_factory_006.__file__).resolve()==helper.resolve(),"wrong imported output helper")
        map_factory_006.write(output,artifacts)
    finally:
        sys.path.pop(0)


def build(repo,h26_zip,mf002_zip,policy=None,output=None):
    policy=check_policy(DEFAULT_POLICY if policy is None else policy)
    read=frozen_module(repo,"omega_absolute_005/mp0_full_readback.py")
    hold=frozen_module(repo,"omega_absolute_005/mp0_full_candidate.py")
    code=frozen_module(repo,"omega_absolute_006/fea_tiles_mf6.py")
    decode=frozen_module(repo,"omega_absolute_006/fea_verify_mf6.py")
    mp0,old=hold.build(repo)
    need(h(mp0)==read.CANDIDATE and old["release"]=="NO_GO" and not any(mp0[48:64]),"wrong immutable held MP0")
    with TemporaryDirectory(prefix="omega007-exact-lod-") as stage:
        source,ir=source_ir(repo,h26_zip,read,Path(stage))
        edges,degree,protected,binding=bind_graph(read,mp0,mf002_zip,source)
        view,levels=plan(edges,degree,protected,policy)
        fea,writer=code.build(repo,view)
        witness=verify(fea,view,edges,degree,protected,policy,decode.verify)
    need(fea[:88]==bytes(88) and writer["status"]=="BLOCKER 001 / NO_GO", "enabled FEA not permitted")
    artifacts={HELD_MP0:mp0,HELD_FEA:fea}
    receipt={
        "schema":"omega007-integrated-pinned-graph-and-typed-lod-v1","source_release":BASE,
        "status":"BLOCKER 001 / NO_GO","immutable_binding":binding,
        "source_osm_sha256":SOURCE_SHA,"source_index_logical_sha256":ir["logical_sha256"],
        "mf002_archive_sha256":read.ARCHIVE,"h26_archive_sha256":H26_ZIP_SHA,
        "policy":policy,"policy_sha256":h(canonical(policy)),"lod":levels,
        "scale_visibility":palette_visibility(KEYS,policy["style_by_level"]),
        "observed_original_spacing_not_an_oem_signoff":PITCH,
        "detailed_l0_uses_same_full_mp0_graph":True,"mp0_authored_token_written":False,
        "native_oem_style_semantics_known":False,"any_navigation_permission":False,
        "iso_created":False,"live_provider_or_frame":False,
        "fea_writer":writer,"independent_fea_wire":witness,
        "artifacts":{name:{"bytes":len(content),"sha256":h(content)} for name,content in artifacts.items()}
    }
    receipt["candidate_context_sha256"]=h(canonical({
        "graph":binding["typed_provenance_sha256"],"source":SOURCE_SHA,
        "policy":receipt["policy_sha256"],"outputs":receipt["artifacts"]
    }))
    if output is not None:
        atomic_output(repo,output,dict(artifacts,**{PROOF:canonical(receipt)+b"\n"}))
    return receipt

    
def reopen(repo,h26_zip,mf002_zip,bundle):
    """Verify a published local disabled pair without running a binary writer."""
    need(bundle.is_dir() and not bundle.is_symlink() and bundle.name.endswith(".NON_DRIVABLE") and
         {p.name for p in bundle.iterdir()}=={HELD_MP0,HELD_FEA,PROOF},
         "unexpected or missing disabled artifacts")
    need(all(x.is_file() and not x.is_symlink() and x.stat().st_size<=8_000_000
         for x in bundle.iterdir()),"unexpected file type or extent")
    receipt=json.loads((bundle/PROOF).read_bytes())
    need(receipt["status"]=="BLOCKER 001 / NO_GO" and receipt["source_release"]==BASE and
         receipt["schema"]=="omega007-integrated-pinned-graph-and-typed-lod-v1",
         "wrong candidate receipt scope")
    mp0=(bundle/HELD_MP0).read_bytes()
    fea=(bundle/HELD_FEA).read_bytes()
    outputs={name:{"bytes":len(content),"sha256":h(content)}
             for name,content in ((HELD_MP0,mp0),(HELD_FEA,fea))}
    read=frozen_module(repo,"omega_absolute_005/mp0_full_readback.py")
    decode=frozen_module(repo,"omega_absolute_006/fea_verify_mf6.py")
    need(outputs==receipt["artifacts"] and h(mp0)==read.CANDIDATE and not any(fea[:88]) and
         not any(mp0[48:64]),"reopened bytes differ from frozen expected roles")
    policy=check_policy(receipt["policy"])
    need(h(canonical(policy))==receipt["policy_sha256"],"unbound policy")
    need(all(receipt[k] is False for k in ("mp0_authored_token_written","native_oem_style_semantics_known",
                                           "any_navigation_permission","iso_created","live_provider_or_frame")),
         "published flags cannot assert prohibited readiness")
    claimed_context = h(canonical({
        "graph":receipt["immutable_binding"]["typed_provenance_sha256"],"source":SOURCE_SHA,
        "policy":receipt["policy_sha256"],"outputs":outputs
    }))
    need(claimed_context==receipt["candidate_context_sha256"],"unbound candidate context")
    with TemporaryDirectory(prefix="omega007-reopen-lod-") as stage:
        source,ir=source_ir(repo,h26_zip,read,Path(stage))
        edges,degree,protected,bind=bind_graph(read,mp0,mf002_zip,source)
        view,levels=plan(edges,degree,protected,policy)
        report=verify(fea,view,edges,degree,protected,policy,decode.verify)
    need(json.loads(canonical(report))==receipt["independent_fea_wire"] and
         json.loads(canonical(bind))==receipt["immutable_binding"] and
         levels==receipt["lod"] and ir["logical_sha256"]==receipt["source_index_logical_sha256"],
         "candidate evidence, source admission, or independent wire accounting drift")
    return {"schema":"omega007-reopened-graph-lod-readback-v1","status":"BLOCKER 001 / NO_GO",
            "source_release":BASE,"reopened_artifacts":outputs,"unchanged_mp0_sha256":h(mp0),
            "source_osm_sha256":SOURCE_SHA,"source_index_logical_sha256":IR_LOGICAL,
            "readback_strokes":report["decoded_directed_strokes"],
            "readback_records":report["checked_records"],"binary_writer_called":False,
            "independent_rectangle_and_binary_readback":True,"live_acceptance_claimed":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","h26_zip","mf002_zip","output"):
        p.add_argument("--"+k.replace("_","-"),type=Path,required=k!="output")
    p.add_argument("--policy",type=Path)
    p.add_argument("--reopen-bundle",type=Path)
    a=p.parse_args()
    if a.policy:
        raw=a.policy.read_bytes()
        need(len(raw)<=64*1024,"oversize explicit policy")
        def strict(v):
            x=dict(v)
            need(len(x)==len(v),"duplicate policy field")
            return x
        a.policy=json.loads(raw,object_pairs_hook=strict)
    reopen_bundle=a.reopen_bundle
    del a.reopen_bundle
    if reopen_bundle:
        need(a.output is None and a.policy is None,"reopen takes the embedded policy; no map is written")
        receipt=reopen(a.repo,a.h26_zip,a.mf002_zip,reopen_bundle)
    else:
        receipt=build(**vars(a))
    print(json.dumps(receipt,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
