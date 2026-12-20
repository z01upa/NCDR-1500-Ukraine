#!/usr/bin/env python3
"""MAP FACTORY v1.3 LAB. Source snapshots and fictional physical maps are distinct artifacts."""
from __future__ import annotations
import argparse
import collections
import importlib
import json
from pathlib import Path
import subprocess
import sys

VERSION = "1.3.0-LAB"
BASE = "0d7d9257dcc30aa00804a17d05b9c884ec55e854"
TREE = Path("research/omega-native-open-blocker-001")
HERE = Path(__file__).resolve().parent
ROLES = ("MP0","RT","FEA","PDX","RD","CTY","RL","IOF","IL","CT","CL","ZONE.CFG")
NO_GO = "BLOCKER 001 / NO_GO"
PROFILE_IDS = ("classic","bridges",*(f"{k}-{n}" for k in ("terrace","switchback") for n in (2,3,4)),
               *(f"scale-{n}" for n in (12,32,64,96)))

def need(condition, message):
    if not condition:
        raise ValueError(message)

def pinned(base):
    base = Path(base).resolve(strict=True)
    git = ["git","--no-replace-objects","-C",str(base)]
    need(subprocess.check_output([*git,"rev-parse","HEAD"],text=True,timeout=15).strip()==BASE,
         "expected exact public OMEGA 021 checkout")
    subprocess.run([*git,"diff","--quiet","HEAD","--",str(TREE)],check=True,timeout=30)
    return base

def module(name, directory):
    directory = directory.resolve(strict=True)
    if str(directory) not in sys.path:
        sys.path.append(str(directory))
    m = importlib.import_module(name)
    need(Path(m.__file__).resolve()==directory/(name+".py"),"unexpected module path: "+name)
    return m

class Factory:
    def __init__(self, base21, *, hist=None):
        self.base = pinned(base21)
        r = self.base/TREE
        h=Path(hist) if hist is not None else None
        self.lab = module("lab_build_018",(h/"r18"/TREE if h else r)/"omega_absolute_018/integration")
        self.storelib = module("store_019",(h/"r19"/TREE if h else r)/"omega_absolute_019/integration")
        self.old = module("map_factory_021",r/"omega_absolute_021/integration")
        self.road = module("osm_source_022",HERE.parent/"road")
        self.address = module("address_source_022",HERE.parent/"resources")

    def archive(self, raw, provenance, *, previous=None):
        """Capture raw XML and original manifest byte-for-byte; optional previous=(xml,manifest)."""
        d = {"xml":raw,"manifest":provenance}
        if previous is not None:
            d["prior-xml"],d["prior-manifest"] = previous
        expected = {"xml","manifest"} | ({"prior-xml","prior-manifest"} if previous is not None else set())
        need(set(d)==expected and all(type(b) is bytes and 0<len(b)<=self.lab.MAX_FILE for b in d.values()),
             "invalid source capture or per-file input bound exceeded")
        return d

    def normalize(self, xml, manifest):
        m = self.lab.parse(manifest)
        need(type(m) is dict and m.get("sha256")==self.lab.sha(xml),"snapshot and provenance mismatch")
        return self.road.parse_snapshot(xml,m,base21=self.base)

    def address_report(self, xml, manifest):
        m = self.lab.parse(manifest)
        need(type(m) is dict and m.get("sha256")==self.lab.sha(xml),"address and provenance mismatch")
        report = self.address.assess_snapshot(xml,expected_sha256=m["sha256"],edition_sha256=None)
        need(report["real_s8_emitted"]==0 and report["driving_allowed"] is False,
             "unbound source intake must not emit an address")
        return report

    def summarize(self, normalized, addresses, delta):
        m=normalized["manifest"]
        records=normalized["records"]
        counts=dict(sorted(collections.Counter(r["kind"] for r in records.values()).items()))
        gap_counts=dict(sorted(collections.Counter(g["code"] for g in normalized["gaps"]).items()))
        need(addresses["source_sha256"]==m["sha256"],"different address and road snapshots")
        return {"version":VERSION,"schema":"omega022-real-source-readiness-v1","status":NO_GO,
                "source_sha256":m["sha256"],"declared_snapshot_utc":m["snapshot_utc"],
                "objects":counts,"normalized_records_sha256":self.lab.sha(self.lab.encode(records)),
                "neutral_segments":normalized["summary"]["segments"],
                "complete_unique_geometry_segments":normalized["summary"]["complete_unique_geometry_segments"],
                "gaps_by_code":gap_counts,"address_report_sha256":self.lab.sha(self.lab.encode(addresses)),
                "previous_snapshot_compared":delta["compared"],"source_imported":True,
                "physical_map_created":False,"routable_edges_emitted":0,"real_s8_emitted":0,
                "resource_roles":{role:("UNRESOLVED_AUTHOR_CONFIGURATION" if role=="ZONE.CFG" else
                                            "NOT_EMITTED_FOR_UNACCEPTED_REAL_SOURCE") for role in ROLES},
                "companion_typ":"NOT_EMITTED","route_calculation":False,"live_atlas":False,"release":False,
                "scope":"offline source accounting only; archived geometry is not driving permission"}

    def oem(self):
        return {"schema":"omega022-independent-oem-readiness-v1","status":NO_GO,
                "gates_promoted":[],"new_board_contract":False,"cold_boot":False,
                "verified_target_sdk":False,"live_w32a":False,"same_session_rom_bytes":None,
                "cdfs_mount":False,"data_manager":False,"route_calculation":False,
                "atlas":False,"physical_acceptance":False,"iso_created":False,
                "scope":"no hardware evidence enters this source transaction"}

    def recipes(self, inputs):
        t=self.lab
        D=lambda v,k:v[k]["INPUT.json"]
        enc=t.encode
        base={Path(p).name:Path(p).read_bytes() for p in (__file__,t.__file__,self.storelib.__file__)}
        rs={**base,Path(self.road.__file__).name:Path(self.road.__file__).read_bytes()}
        ad={**base,Path(self.address.__file__).name:Path(self.address.__file__).read_bytes()}
        # Record imported compiler dependency contents, not a caller-supplied implementation label.
        prior=self.base/TREE/"omega_absolute_021/road"
        for p in sorted(prior.glob("*.py")):
            rs["021/road/"+p.name]=p.read_bytes()
        def data_stage(v):
            return {k+(".txt" if k.endswith("xml") else ".json"):D(v,k) for k in inputs}
        ways=[t.Recipe("source-capture",tuple(sorted(inputs)),base,data_stage),
              t.Recipe("source-model",("xml","manifest"),rs,
                       lambda v:{"MODEL.json":enc(self.normalize(D(v,"xml"),D(v,"manifest")))}),
              t.Recipe("source-addresses",("xml","manifest"),ad,
                       lambda v:{"ADDRESS.json":enc(self.address_report(D(v,"xml"),D(v,"manifest")))}),
              t.Recipe("oem-readiness",(),base,lambda v:{"OEM.json":enc(self.oem())})]
        def change(v):
            if "prior-xml" not in inputs:
                return {"DELTA.json":enc({"compared":False,"reason":"NO_PREVIOUS_SNAPSHOT_SUPPLIED"})}
            old=self.normalize(D(v,"prior-xml"),D(v,"prior-manifest"))
            new=t.parse(v["source-model"]["MODEL.json"])
            diff=self.road.diff_snapshots(old,new)
            return {"DELTA.json":enc({"compared":True,"previous_sha256":old["manifest"]["sha256"],
                                     "current_sha256":new["manifest"]["sha256"],"diff":diff})}
        dep=("source-model","prior-xml","prior-manifest") if "prior-xml" in inputs else ("source-model",)
        ways.append(t.Recipe("source-delta",dep,rs,change))
        def summarize(v):
            norm=t.parse(v["source-model"]["MODEL.json"])
            address=t.parse(v["source-addresses"]["ADDRESS.json"]); delta=t.parse(v["source-delta"]["DELTA.json"])
            return {"READINESS.json":enc(self.summarize(norm,address,delta))}
        ways.append(t.Recipe("source-readiness",tuple(q.name for q in ways),{**rs,**ad},summarize))
        return ways

    def route_choices(self, hist, store_path, *, reverse=False):
        """Use both actual MP0 editions from an independently sealed fictional generation."""
        hist=Path(hist)
        ctx=self.old.context(*(hist/f"r{i}" for i in (20,19,18,17,16)))
        scale,res,nav=self.old.lanes()
        choice=module("route_choice_022",HERE.parent/"navigation")
        t=self.lab
        with self.storelib.Store019(store_path).view() as (key,d,m):
            old=self.old.reopen(ctx,d/"stages",m)
            p=old["profile"]
            need(p["recipe"]=="scaled-021","requires a supported decoded scaled fictional profile")
            s,z=(p["target"],p["start"]) if reverse else (p["start"],p["target"])
            summaries={}
            for ed in ("a","b"):
                name="mp0-"+ed
                files=t.read_outputs(d/"stages"/name,m["stages"][name]["files"])
                road=self.old.road_open(ctx,scale,files)
                proof=choice.certify(nav.RouteGraph(road),s,z)
                need(proof["edition_sha256"]==road["edition_sha256"] and proof["native_route_calculation"] is False,
                     "choice certificate not scoped to exact disabled edition")
                seqs=[[(r["logical_edge"],r["direction_side"],r["first_offset"],r["last_offset"]) for r in row]
                      for row in proof["alternatives"]]
                summaries[ed]={"classification":proof["classification"],"stored_units":proof["stored_units"],
                    "witnesses":len(seqs),"physical_edition_sha256":proof["edition_sha256"],
                    "logical_sequences_sha256":t.sha(t.encode(seqs)),"proof_sha256":t.sha(t.encode(proof))}
            x,y=summaries.values()
            need(all(x[k]==y[k] for k in ("classification","stored_units","witnesses","logical_sequences_sha256")),
                 "physical layout changed choice certificate")
            return {"version":VERSION,"profile":p["id"],"generation":key,"source":s,"target":z,
                    "editions":summaries,"status":NO_GO,"native_route_calculation":False,"live_atlas":False}

    def store(self, path, create=False):
        need(Path(path).name.endswith(".SOURCE.NON_DRIVABLE"),"dedicated .SOURCE.NON_DRIVABLE store required")
        st=self.storelib.Store019(path,create=create)
        return st

    def reopen(self, stages, manifest):
        """Recompute from captured exact bytes, not from a stored ready flag or count."""
        t=self.lab
        groups={n:t.read_outputs(stages/n,row["files"]) for n,row in manifest["stages"].items()}
        need(manifest["status"]==NO_GO and manifest["targets"]==["source-readiness"],"wrong store provenance")
        files=groups["source-capture"]
        need(set(files) in ({"xml.txt","manifest.json"},{"xml.txt","manifest.json","prior-xml.txt","prior-manifest.json"}),
             "unexpected source archive")
        inputs={k.rsplit(".",1)[0]:v for k,v in files.items()}
        need({k:t.sha(v) for k,v in inputs.items()}==manifest["inputs"],"source capture and manifest disagree")
        ways=self.recipes(inputs)
        need({r.name for r in ways}==set(groups),"unexpected stages")
        computed={k:{"INPUT.json":v} for k,v in inputs.items()}
        for r in ways:
            need(manifest["stages"][r.name]["source_sha256"]==t.fingerprint(r.source),
                 "recipe changed; recompile in current revision")
            result=r.compile({k:computed[k] for k in r.deps})
            need(result==groups[r.name],"independent source replay mismatch: "+r.name)
            computed[r.name]=result
        return t.parse(computed["source-readiness"]["READINESS.json"])

    def build(self, path, inputs, reserve=1<<20, fault=None):
        st=self.store(path,True)
        return st.build(self.recipes(inputs),inputs,["source-readiness"],verify=self.reopen,reserve=reserve,
                        **({"fault":fault} if fault is not None else {}))

    def verify(self, path, generation=None):
        with self.store(path).view(generation) as (key,d,m):
            return {"generation":key,"result":self.reopen(d/"stages",m)}

    def repair_source_index(self, path, apply=False):
        """Repair only verified stage references; never swap or rewrite a generation."""
        st=self.store(path)
        with st.locked(True):
            key,index=st.state()
            need(key is not None,"no active generation")
            p,m=st.checked(key)
            self.reopen(p/"stages",m)
            cached={key:m}; filtered={}; stale=[]
            for stagekey,(g,name) in sorted(index.items()):
                if g not in cached:
                    try: cached[g]=st.checked(g)[1]
                    except (ValueError,KeyError,TypeError,IndexError,OSError): cached[g]=None
                row=cached[g]
                if row is not None and row.get("targets")==["source-readiness"] and row["stages"].get(name,{}).get("key")==stagekey:
                    filtered[stagekey]=[g,name]
                else: stale.append(stagekey)
            for name,row in m["stages"].items():
                filtered.setdefault(row["key"],[key,name])
            need(len(filtered)<=self.lab.MAX_CACHE,"cache limit reached")
            if apply and filtered!=index: st.publish_pointer(key,filtered)
            return {"generation":key,"invalid_references":len(stale),"applied":apply,"active_changed":False}

def cli(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    parser.add_argument("--base21",required=True,type=Path)
    actions=parser.add_subparsers(dest="task",required=True)
    actions.add_parser("profiles"); actions.add_parser("release-guard")
    route=actions.add_parser("route-choices",help="independent alternatives on verified scale fixture MP0")
    route.add_argument("--hist",required=True,type=Path)
    route.add_argument("--store",required=True,type=Path)
    route.add_argument("--reverse",action="store_true")
    legacy=actions.add_parser("lab",help="use fixed v1.2 CLI on 12 held fictional profiles")
    legacy.add_argument("arguments",nargs=argparse.REMAINDER)
    for op in ("source-build","source-verify","source-repair-cache","source-recover","source-prune"):
        p=actions.add_parser(op);p.add_argument("--store",type=Path,required=True)
        if op=="source-build":
            for n in ("xml","manifest","prior-xml","prior-manifest"):
                p.add_argument("--"+n,type=Path,required=not n.startswith("prior"))
            p.add_argument("--reserve-bytes",type=int,default=1<<20)
        if op in ("source-verify","source-prune"):
            p.add_argument("--generation",required=op=="source-prune")
        if op in ("source-repair-cache","source-recover","source-prune"):
            p.add_argument("--apply",action="store_true")
    q=parser.parse_args(argv)
    try:
        if q.task=="lab":
            base=pinned(q.base21)
            old=module("map_factory_021",base/TREE/"omega_absolute_021/integration")
            args=q.arguments[1:] if q.arguments[:1]==["--"] else q.arguments
            return old.cli(args)
        f=Factory(q.base21,hist=q.hist if q.task=="route-choices" else None);t=f.lab
        if q.task=="profiles":
            result={"version":VERSION,"frozen_fictional_profiles":list(PROFILE_IDS),
                    "real_mode":"source intake only","status":NO_GO}
        elif q.task=="route-choices":result=f.route_choices(q.hist,q.store,reverse=q.reverse)
        elif q.task=="source-build":
            need(bool(q.prior_xml)==bool(q.prior_manifest),"prior XML and manifest must be supplied together")
            pair=(t.read(q.prior_xml),t.read(q.prior_manifest)) if q.prior_xml else None
            inputs=f.archive(t.read(q.xml),t.read(q.manifest),previous=pair)
            result=f.build(q.store,inputs,q.reserve_bytes)[0]
        elif q.task=="source-verify": result=f.verify(q.store,q.generation)
        elif q.task=="source-repair-cache":result=f.repair_source_index(q.store,q.apply)
        elif q.task=="source-recover":result=f.store(q.store).recover_staging(apply=q.apply)
        elif q.task=="source-prune":result=f.store(q.store).prune(q.generation,apply=q.apply)
        else: result=f.oem()
        sys.stdout.buffer.write(t.encode(result))
        return 3 if q.task=="release-guard" else 0
    except (OSError,ValueError,KeyError,TypeError,IndexError,ImportError,AttributeError,subprocess.SubprocessError) as exc:
        print("refused: "+str(exc),file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(cli())
