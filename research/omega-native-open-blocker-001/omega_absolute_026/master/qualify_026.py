"""Independent CLI runs on O25 verified regional SQLite files. Private products stay in work directory."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import tempfile
import time

CLI=Path(__file__).with_name("format_factory_026.py")
WAYS={"kharkiv":89503763,"pisochyn":23297170,"dnipro":4422341,"kryvyi-rih":25950684,"multiregion-windows":89503763}
def j(p):return json.loads(Path(p).read_bytes())
def hfile(p):
    with Path(p).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def canon(v):return (json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n").encode()
def call(*args,expected=0):
    start=time.monotonic()
    cmd=[sys.executable,"-B",str(CLI),*map(str,args)]
    proc=subprocess.run(cmd,env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1"),capture_output=True)
    if proc.returncode!=expected:
        raise ValueError("unexpected exit for %s: %s, %s"%(args[0],proc.returncode,proc.stderr.decode(errors="replace")[-1100:]))
    return (json.loads(proc.stdout) if proc.stdout else None,round(time.monotonic()-start,3))
def compact(row):
    c=row['crosscheck']; g=c['graphic_physical_join']; rd=row['readback']
    return {"profile":row['source']['profile'],"way":c['way'],"source_geometry_sha256":row['source']['geometry_db_sha256'],
        "segments":c['source_segments'],"oriented_stroke_matches":g['oriented_matches'],"stroke_sha256":g['wire_sha256'],
        "occupied_cells":g['occupied'],"slot_to_stroke_sha256":g['slot_to_stroke_sha256'],
        "exact_names":c['exact_name_queries'],"withheld_names_by_field":{a['field']:a['state'] for a in c['term_lookup']['aliases'] if not a['key']},
        "edition_sha256":row['edition_sha256'],"readback":rd}
def all_files(d):
    return {str(p.relative_to(d)):hfile(p) for p in sorted(d.rglob("*")) if p.is_file()}

def experiments(source_dir,work,profiles,rest=False):
    work=Path(work);work.mkdir(mode=0o700,exist_ok=False)
    def twin(profile):
        src=source_dir/(profile+"-1.sqlite")
        way=WAYS[profile];rows=[];times=[]
        for s in ("A","B"):
            out=work/(profile+"-"+s+".NON_DRIVABLE")
            row,t=call("compile",src,out,"--way",way);rows.append(row);times.append(t)
        a,b=[work/(profile+"-"+s+".NON_DRIVABLE") for s in ("A","B")]
        files=all_files(a)
        if files!=all_files(b) or rows[0]!=rows[1]:raise ValueError("independent builds differ: "+profile)
        reopened,t=call("open",src,b,"--edition-sha256",rows[0]['edition_sha256'])
        if reopened!=rows[0]:raise ValueError("separate provider open failed")
        return {**compact(reopened),"both_added_directory_files":len(files),"seconds_two_builds":times,"seconds_reopen":t,
            "two_clean_builds_identical":True,"independent_open_identical":True}
    rows=[twin(p) for p in profiles]
    results={"schema":"omega026-master-qualification/v1","profiles":rows,"release":"BLOCKER 001 / NO_GO"}
    if rest:
        if profiles[0]!="kharkiv":raise ValueError("faults exercise the qualified Kharkiv profile")
        src=source_dir/"kharkiv-1.sqlite";way=WAYS["kharkiv"];out=work/"kharkiv-A.NON_DRIVABLE"
        pin=rows[0]["edition_sha256"]; good=all_files(out);active=lambda:all_files(out)==good
        cases=[]
        def refused(case,*args):
            call(*args,expected=2);cases.append(case)
            if not active():raise ValueError("original generation changed: "+case)
        refused("foreign edition pin","open",src,out,"--edition-sha256","0"*64)
        refused("different known geometry","open",source_dir/"pisochyn-1.sqlite",out,"--edition-sha256",pin)
        refused("existing destination","compile",src,out,"--way",way)
        refused("installation-shaped destination","compile",src,work/"device.iso","--way",way)
        no_way=work/"missing.NON_DRIVABLE"
        refused("unknown source way","compile",src,no_way,"--way",9223372036854775807)
        if no_way.exists():raise ValueError("failed build published a partial product")
        altered=work/"mutated.NON_DRIVABLE";shutil.copytree(out,altered)
        alien=altered/"extra";alien.write_bytes(b"x")
        refused("unlisted member","open",src,altered,"--edition-sha256",pin);alien.unlink()
        path=altered/"fields.NON_DRIVABLE"/"S5.fields"; data=bytearray(path.read_bytes());data[-1]^=1;path.write_bytes(data)
        refused("same size changed geometry","open",src,altered,"--edition-sha256",pin)
        # Recompute the copy's outer/inner digests: SHA integrity is not semantic agreement.
        field=altered/"fields.NON_DRIVABLE"/"BUILD.json";m=j(field);m["artifacts"][path.name]["sha256"]=hfile(path)
        field.write_text(json.dumps(m,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf8")
        ep=altered/"OFFLINE-EDITION.json";ed=j(ep)
        for r in ed["files"]:
            f=altered/r["path"];r.update(size=f.stat().st_size,sha256=hfile(f))
        ep.write_bytes(canon(ed))
        refused("resealed changed S5 metric","open",src,altered,"--edition-sha256",hfile(ep))
        guard,_=call("release-guard",expected=3)
        results.update(negative_refusals=cases,release_guard=guard,previous_generation_unchanged=active())
    return results
if __name__=="__main__":
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("qualified_geometry_directory",type=Path);a.add_argument("new_private_workdir",type=Path)
    a.add_argument("--profiles",nargs="+",choices=list(WAYS),default=list(WAYS));a.add_argument("--faults",action="store_true")
    args=a.parse_args()
    print(json.dumps(experiments(args.qualified_geometry_directory,args.new_private_workdir,args.profiles,args.faults),ensure_ascii=False,sort_keys=True,indent=2))
