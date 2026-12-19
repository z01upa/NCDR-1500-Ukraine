#!/usr/bin/env python3
"""Run pinned OMEGA stages as one offline transaction. Never master or release media."""
from argparse import ArgumentParser
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

BASE_008 = "bb77e78e59eed93179345b1d4cd2a11f5c69a387"
BASE_007 = "547ae45cc486e1aa4175e2dacd371287b5d22064"
ROOT = Path("research/omega-native-open-blocker-001")
OLD = ROOT / "omega_absolute_008"
INTEGRATION = Path(__file__).resolve().parent
ASSEMBLY = INTEGRATION.parent
FROZEN_008_MANIFEST = "978bee01d0ba2b81a94bbd49b21ec2fd64a7b77ad4e3ebd3ac2da14c5de7558b"
FROZEN_008_MATRIX = "02445f3766d6b49f6b1e1408c6c8fecb08bb7935cb3bf027fbc2dc07084dc965"
TARGETS = {"MP0","RT","FEA","PDX","RD","CTY","RL","IOF","IL","CT","CL","ZONE.CFG"}
HELD = {"MP0","RT","FEA","RD","CTY","RL","CT","CL"}
VERSION = "omega009-full-chain-offline-v1"
NO_GO = "BLOCKER 001 / NO_GO"
H26_MP0 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
H26_FEA = "26f07286a00963867ea1ed057cc3c73ca1532f47c7c5ea0a9b22136ed78b8119"
RESULT = "FULL-CHAIN-009.json"
MATRIX = "ACCEPTANCE-008-FROZEN.json"
MARKER = "HOLD-NOT-INSTALLABLE.txt"
OLD_GRAPH = "large-graph/large_mp0_008.py"
NEW_COMPONENT_SHA256 = {
    "resource_chain_009.py":"2b1d23e93cb7aeb01e806b67623c172c1546e5a1431eb306e8f181b724dd5c7b",
    "osm_semantics_009.py":"644b8503820fd88b53c048fc3b3814a82fba64868bd86dca1e091341ed669b5a",
    "mp0_semantic_binding_009.py":"1f1503b625d7f716578470aedf6d5500bd27ac4a4ed7b055695ba1a872174572",
}
FRESH_GEOMETRY_MP0 = "geometry.NON_DRIVABLE/resource/MP0.NON_DRIVABLE.mp0lab"
H26_PAYLOAD = "resource-chain.NON_DRIVABLE"
H26_LOD_RECEIPT="7ba008dec810349ab1a9155248c4692b4cb746f2a608a087db309f26d810c292"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def no_duplicates(pairs):
    out={}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key]=value
    return out


def reject_constant(value):
    raise ValueError("nonfinite JSON: "+value)


def load(raw):
    return json.loads(raw, object_pairs_hook=no_duplicates, parse_constant=reject_constant)


def bytes_json(obj):
    return (json.dumps(obj, ensure_ascii=True, allow_nan=False, sort_keys=True, indent=2)+"\n").encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    require(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value), "invalid SHA-256 syntax")
    return value


def plain_path(path):
    p = Path(os.path.abspath(path))
    # Reject aliased inputs/outputs: pure lexical path plus every ancestor.
    require(not any(q.is_symlink() for q in (p, *p.parents)), "symlink path not permitted")
    return p


def read_file(path, bound=2*2**20):
    path = plain_path(path)
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=bound,
                "not a bounded unique regular file: "+path.name)
        raw=f.read(bound+1)
    require(len(raw)==st.st_size,"changed input: "+path.name)
    return raw


def identify(path, maximum=1024**3):
    path=plain_path(path)
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    h=hashlib.sha256()
    n=0
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=maximum,
                "not a bounded unique regular file: "+path.name)
        for block in iter(lambda:f.read(1<<20),b""):
            n+=len(block)
            require(n<=maximum,"file exceeded cap while reading: "+path.name)
            h.update(block)
        now=os.fstat(f.fileno())
    require((st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(n,now.st_mtime_ns,now.st_ctime_ns),
            "changed file while hashing: "+path.name)
    return dict(bytes=n,sha256=h.hexdigest())


def commit(repo, expected):
    require(subprocess.check_output(["git","-C",str(repo),"rev-parse","HEAD"],text=True,
                                    timeout=20).strip()==expected,
            "wrong repository revision; expected "+expected)


def old_blob(repo, ref, name, cap):
    b=subprocess.run(["git","-C",str(repo),"show",ref+":"+str(name)],check=True,
                     capture_output=True,timeout=20).stdout
    require(0<len(b)<=cap, "unexpected pinned blob length")
    return b


def frozen(repo):
    commit(repo, BASE_008)
    want=read_file(repo/OLD/"SHA256-MANIFEST.json")
    require(sha(want)==FROZEN_008_MANIFEST and
            want==old_blob(repo,BASE_008,OLD/"SHA256-MANIFEST.json",2**20), "008 manifest drift")
    doc=load(want)
    require(len(doc["files"])==125,"incomplete corpus")
    for name,row in doc["files"].items():
        require(safe_rel(name), "invalid frozen member path")
        require(identify(repo/OLD/name,2**21)==row,"008 working member changed: "+name)
    matrix=read_file(repo/OLD/"release-engineering/ACCEPTANCE-008.json")
    require(sha(matrix)==FROZEN_008_MATRIX,"008 acceptance drift")
    md=load(matrix)
    require(md["gate_total"]==len(md["gates"])==31 and len(md["historical_crosswalk"])==17 and
            set(md["resources"])==TARGETS and md["passed_scoped"]==["B01","D05"] and
            md["historical_gates_confirmed"]==0 and md["native_system_gates_confirmed"]==0 and
            md["physical_gates_confirmed"]==0, "matrix scope drift")
    return matrix


def safe_rel(name):
    return isinstance(name,str) and len(name)<=250 and all(
        x not in {".",".."} and re.fullmatch(r"[A-Za-z0-9_+.-]{1,128}",x)
        for x in name.split("/"))


def inventory(target):
    target=plain_path(target)
    require(target.is_dir(),"expected transaction directory")
    rows={}
    for i,path in enumerate(sorted(target.rglob("*"))):
        name=path.relative_to(target).as_posix()
        require(i<1000 and safe_rel(name) and not path.is_symlink() and
                not name.lower().endswith((".iso",".bin",".exe",".dll",".img",".zip",".pbf")),
                "unexpected capsule member: "+name)
        if path.is_dir(): continue
        if name==RESULT: continue
        rows[name]=identify(path,128*2**20)
    require(1<=len(rows)<=998,"no retained transaction contents")
    return rows


def directory_set(target):
    return {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_dir()}


def compare_files(left, right, members):
    require(left.resolve()!=right.resolve() and directory_set(left)==directory_set(right),"different transaction tree")
    for name in members:
        with (left/name).open("rb") as a,(right/name).open("rb") as b:
            while True:
                chunk=a.read(1<<20)
                require(chunk==b.read(1<<20),"transaction byte mismatch: "+name)
                if not chunk: break


def save(path,raw):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,"O_NOFOLLOW",0),0o600)
    with os.fdopen(fd,"wb") as f:
        require(f.write(raw)==len(raw),"short write")
        f.flush()
        os.fsync(f.fileno())


def atomic_rename(source,target):
    require(sys.platform.startswith("linux"),"atomic publish available in this wrapper only on Linux")
    op=getattr(ctypes.CDLL(None,use_errno=True),"renameat2",None)
    require(op is not None,"kernel no-replace rename unavailable")
    op.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    op.restype=ctypes.c_int
    if op(-100,os.fsencode(source),-100,os.fsencode(target),1)!=0:
        code=ctypes.get_errno()
        raise OSError(code,os.strerror(code),target)


def run(script,*args):
    script=plain_path(script)
    version=identify(script,2**20)
    if script.name in NEW_COMPONENT_SHA256:
        require(version["sha256"]==NEW_COMPONENT_SHA256[script.name], "unpinned 009 child tool: "+script.name)
    p=subprocess.run([sys.executable,"-B",str(script),*map(str,args)],capture_output=True,timeout=600)
    require(p.returncode==0, script.name+" exit "+str(p.returncode)+": "+
            p.stderr.decode("utf-8",errors="replace")[-1200:].strip())
    require(0<len(p.stdout)<=2**21,script.name+" report outside bound")
    report=load(p.stdout)
    require(type(report) is dict and version==identify(script,2**20),script.name+" invalid/changing report")
    return report


def artifact_by_hash(inventory_, value):
    matches=[k for k,x in inventory_.items() if x["sha256"]==value]
    require(len(matches)==1,"need one held artifact for exact digest "+value[:12])
    return matches[0]


def h26(args, stage):
    chain=run(ASSEMBLY/"resource-chain/resource_chain_009.py","build",
              "--repo",args.repo,"--h26-zip",args.h26_zip,"--mf002-zip",args.mf002_zip,
              "--output",stage/H26_PAYLOAD)
    require(chain["schema"]=="omega009-eight-resource-chain-v1" and chain["release"]=="NO_GO" and
            chain["graph_mp0_sha256"]==H26_MP0 and pin(chain["source_osm_sha256"]) and
            set(chain["roles"])==TARGETS and chain["held_roles"]==len(HELD) and
            all(x["native_accepted"] is False and x["graph_mp0_sha256"]==H26_MP0 and
                x["ordered_source_scope_sha256"]==chain["source_osm_sha256"] and
                (x["artifact"] is not None)==(k in HELD) for k,x in chain["roles"].items()),
            "wrong H26 resource-chain binding")
    report=run(ASSEMBLY/"resource-chain/resource_chain_009.py","verify",
               "--repo",args.repo,"--h26-zip",args.h26_zip,"--mf002-zip",args.mf002_zip,
               "--output",stage/H26_PAYLOAD)
    require(report["schema"]=="omega009-independent-eight-resource-readback-v1" and
            report["graph_mp0_sha256"]==H26_MP0 and report["source_osm_sha256"]==chain["source_osm_sha256"] and
            report["held_roles"]==len(HELD) and report["uses_writer"] is False and
            report["stock_frame_or_route"] is False, "unverified H26 resource-chain readback")
    save(stage/"RESOURCE-CHAIN-REPORT-009.json",bytes_json(chain))
    members=inventory(stage/H26_PAYLOAD)
    mp0=artifact_by_hash(members,H26_MP0)
    fea=artifact_by_hash(members,H26_FEA)
    return dict(source_osm_sha256=chain["source_osm_sha256"], graph_mp0_sha256=H26_MP0,
                held_count=len(HELD), physical_graph_path=f"{H26_PAYLOAD}/{mp0}",
                physical_fea_path=f"{H26_PAYLOAD}/{fea}", semantic_xml_sha256=None,
                graph_lineage_receipt=None, native_author_data_accepted=False,
                semantics_scope="frozen H26 source not the new PBF witness",
                evidence_reports=dict(resource_chain_sha256=sha(bytes_json(chain)),
                   independent_resource_chain_sha256=sha(bytes_json(report))))


def validate_chain(semantic,lineage,mp0,road,xml,ledger,capsule):
    require(semantic["schema"]=="omega009-osm-semantics-v1" and semantic["base_commit"]==BASE_008
            and semantic["release"]=="NO_GO" and semantic["routing_certified"] is False and
            semantic["input"]["road_xml_sha256"]==road and
            semantic["semantic_xml"]["sha256"]==xml["sha256"] and
            semantic["semantic_xml"]["bytes"]==xml["bytes"],"mixed or unauthorized semantics witness")
    require(lineage["schema"]=="omega009-mp0-lineage-v1" and lineage["base_commit"]==BASE_008 and
            lineage["source_pbf_sha256"]==pin(semantic["input"]["pbf_sha256"]) and
            lineage["release"]=="NO_GO" and lineage["routing_certified"] is False and
            lineage["independent_physical_readback"] is True and lineage["physical_graph_unchanged"] is True and
            lineage["semantic_receipt_sha256"]==sha(bytes_json(semantic)) and
            lineage["mp0_sha256"]==mp0 and
            lineage["capsule_sha256"]==capsule and lineage["road_xml_sha256"]==road and
            lineage["semantic_xml_sha256"]==xml["sha256"] and
            lineage["edge_ledger_sha256"]==ledger["sha256"] and
            lineage["edge_ledger_bytes"]==ledger["bytes"],"mixed or unauthorized physical graph witness")


def fresh(args,stage):
    commit(args.repo_007,BASE_007)
    road=identify(args.road_xml,40*2**20)["sha256"]
    house=stage/"geometry.NON_DRIVABLE"
    sem=stage/"semantic.private.osm"
    sem_report=stage/"SEMANTIC-REPORT-009.json"
    keymap=stage/"physical-keys.private.jsonl"
    geom=run(args.repo/OLD/OLD_GRAPH,"build","--repo",args.repo_007,"--config",args.config,
             "--osm",args.road_xml,"--output",house)
    semantic=run(ASSEMBLY/"road-semantics/osm_semantics_009.py","--repo-008",args.repo,
                 "--pbf",args.pbf,"--road-osm",args.road_xml,"--road-sha256",road,
                 "--semantic-output",sem)
    save(sem_report,bytes_json(semantic))
    lineage=run(ASSEMBLY/"road-semantics/mp0_semantic_binding_009.py","--repo-008",args.repo,
                "--repo-007",args.repo_007,"--pbf",args.pbf,"--config",args.config,"--road-osm",args.road_xml,
                "--semantic-osm",sem,"--semantic-receipt",sem_report,
                "--capsule",house,"--output",keymap)
    mp0=identify(stage/FRESH_GEOMETRY_MP0)["sha256"]
    capsule=identify(house/"CAPSULE.json")["sha256"]
    xml,ledger=identify(sem,128*2**20),identify(keymap,128*2**20)
    validate_chain(semantic,lineage,mp0,road,xml,ledger,capsule)
    require(geom["capsule_sha256"]==capsule,"capsule receipt drift")
    save(stage/"PHYSICAL-KEY-LINEAGE-009.json",bytes_json(lineage))
    return dict(source_osm_sha256=road,graph_mp0_sha256=mp0,held_count=1,
                physical_graph_path=FRESH_GEOMETRY_MP0,physical_fea_path=None,
                semantic_xml_sha256=xml["sha256"],graph_lineage_receipt=sha(bytes_json(lineage)),
                native_author_data_accepted=False,
                semantics_scope="preserved source evidence and physical scope; NOT encoded as native MP0 routing controls",
                evidence_reports=dict(semantic_sha256=sha(bytes_json(semantic)),
                   lineage_sha256=sha(bytes_json(lineage)), geometry_sha256=sha(bytes_json(geom))))


def create(args,stage):
    matrix=frozen(args.repo)
    stage.mkdir(mode=0o700)
    current=h26(args,stage) if args.lane=="h26" else fresh(args,stage)
    save(stage/MATRIX,matrix)
    save(stage/MARKER,b"BLOCKER 001 / NO_GO\nOFFLINE. NOT INSTALLABLE. NOT FOR ROUTING. DO NOT WRITE TO MEDIA.\n")
    md=load(matrix)
    status={role:{
       "historical_status": md["resources"][role]["payload_state"],
       "this_capsule_binary_held": role in (HELD if args.lane=="h26" else {"MP0"}),
       "native_accepted":False,
       "cross_lane_transfer_allowed":False,
    } for role in sorted(TARGETS)}
    receipt=dict(schema=VERSION, base_commit=BASE_008, release=NO_GO, lane=args.lane,
                 installable=False, drivable=False, media_generation_available=False,
                 current=current, roles=status, inventory=inventory(stage),
                 frozen_matrix_sha256=FROZEN_008_MATRIX, prior_gate_total=31,
                 prior_historical_gate_total=17, gates_promoted=[])
    save(stage/RESULT,bytes_json(receipt))
    return receipt


def inspect(target):
    require(target.name.endswith(".NON_DRIVABLE"),"need .NON_DRIVABLE suffix")
    raw=read_file(target/RESULT)
    d=load(raw)
    require(raw==bytes_json(d) and d["schema"]==VERSION and d["base_commit"]==BASE_008 and
            d["release"]==NO_GO and all(d[k] is False for k in
              ("installable","drivable","media_generation_available")) and
            d["gates_promoted"]==[] and
            set(d["roles"])==TARGETS and all(v["native_accepted"] is False and
                v["cross_lane_transfer_allowed"] is False for v in d["roles"].values()) and
            read_file(target/MATRIX) and sha(read_file(target/MATRIX))==FROZEN_008_MATRIX and
            inventory(target)==d["inventory"],"capsule schema, claimed scope, or inventory changed")
    return d


def prepare_atlas(capsule,destination):
    """Stage exact already-held inputs for an unchanged detached graphics readback."""
    capsule,destination=plain_path(capsule),plain_path(destination)
    doc=inspect(capsule)
    current=doc["current"]
    require(doc["lane"]=="h26" and current["graph_mp0_sha256"]==H26_MP0,
            "Atlas pair is scoped to the exact H26 graph; no numeric key transfer")
    require(destination.name.endswith(".NON_DRIVABLE") and destination.parent.is_dir() and
            not os.path.lexists(destination),"need a fresh detached Atlas directory")
    names=(
            ("GEO-BASIS.NON_DRIVABLE.mp0lab",current["physical_graph_path"],H26_MP0),
            ("GRAPH-DISPLAY.NON_DRIVABLE.fealab",current["physical_fea_path"],H26_FEA),
            ("GRAPH-DISPLAY-RECEIPT.json",H26_PAYLOAD+"/proof/GRAPH-DISPLAY-RECEIPT.json",H26_LOD_RECEIPT),
    )
    with tempfile.TemporaryDirectory(prefix=".omega009-atlas-",dir=destination.parent) as tmp:
        stage=Path(tmp)/"pair"
        stage.mkdir(mode=0o700)
        rows={}
        for name,relative,digest in names:
            require(relative in doc["inventory"] and safe_rel(relative),"unlisted Atlas input")
            b=read_file(capsule/relative)
            require(sha(b)==digest, "Atlas input differs from pinned FEA/graph/receipt")
            save(stage/name,b)
            rows[name]=dict(bytes=len(b),sha256=sha(b))
        atomic_rename(stage,destination)
    return dict(schema="omega009-detached-atlas-pair-v1",release=NO_GO,
                native_frame_observed=False, source_capsule_manifest_sha256=sha(bytes_json(doc)),
                graph_mp0_sha256=H26_MP0, artifacts=rows)


def geometries_agree(args,existing,recreated):
    if args.lane!="semantic": return None
    return run(args.repo/OLD/OLD_GRAPH,"verify","--repo",args.repo_007,"--config",args.config,
               "--osm",args.road_xml,"--output",existing/"geometry.NON_DRIVABLE",
               "--second",recreated/"geometry.NON_DRIVABLE")


def execute(a):
    target=plain_path(a.output)
    require(target.name.endswith(".NON_DRIVABLE") and target.parent.is_dir(),
            "need fresh .NON_DRIVABLE target under existing parent")
    if a.action=="release-guard":
        # A validated manifest never authorizes a release.
        inspect(target)
        return dict(state=NO_GO,media_or_iso_written=False),3
    if a.action=="build":
        require(not os.path.lexists(target),"refusing existing output")
    else:
        old=inspect(target)
        require(old["lane"]==a.lane,"wrong transaction lane")
    with tempfile.TemporaryDirectory(prefix=".omega009-",dir=target.parent) as tmp:
        stage=Path(tmp)/"new.NON_DRIVABLE"
        made=create(a,stage)
        require(inspect(stage)==made,"self-check failed")
        if a.action=="build":
            atomic_rename(stage,target)
            return made,0
        require(old==made and read_file(target/RESULT)==read_file(stage/RESULT),
                "clean reconstruction differs or mixed resource editions")
        compare_files(target,stage, {RESULT,*old["inventory"]})
        native_geom=geometries_agree(a,target,stage)
        return dict(schema=VERSION,release=NO_GO,lane=a.lane,distinct_clean_reconstruction=True,
                    identical_files=len(old["inventory"])+1,manifest_sha256=sha(bytes_json(old)),
                    source_osm_sha256=old["current"]["source_osm_sha256"],
                    graph_mp0_sha256=old["current"]["graph_mp0_sha256"],
                    physical_key_semantic_sidecar_verified=old["current"]["semantic_xml_sha256"] is not None,
                    separated_old_geometry_reader_verified=native_geom is not None,
                    native_route_or_acceptance=False),0


def main():
    parser=ArgumentParser(description=__doc__)
    subs=parser.add_subparsers(dest="action",required=True)
    for action in ("build","verify","release-guard","prepare-atlas"):
        s=subs.add_parser(action)
        s.add_argument("--output",type=Path,required=True)
        if action=="prepare-atlas": s.add_argument("--capsule",type=Path,required=True)
        elif action!="release-guard":
            s.add_argument("--repo",type=Path,required=True)
            s.add_argument("--lane",choices=("h26","semantic"),required=True)
            for name in ("h26-zip","mf002-zip","repo-007","pbf","road-xml","config"):
                s.add_argument("--"+name,type=Path)
    a=parser.parse_args()
    try:
        if a.action=="prepare-atlas":
            sys.stdout.buffer.write(bytes_json(prepare_atlas(a.capsule,a.output)))
            return
        if a.action!="release-guard":
            old=(a.h26_zip,a.mf002_zip)
            sem=(a.repo_007,a.pbf,a.road_xml,a.config)
            require((all(old) and not any(sem)) if a.lane=="h26" else
                    (all(sem) and not any(old)), "provide exactly the chosen lane's inputs; mixing prohibited")
            for k,v in vars(a).items():
                if isinstance(v,Path): setattr(a,k,plain_path(v))
        result,code=execute(a)
        sys.stdout.buffer.write(bytes_json(result))
        raise SystemExit(code)
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        parser.exit(2,"BLOCKED (NO_GO): "+str(e)+"\n")


if __name__=="__main__":
    main()
