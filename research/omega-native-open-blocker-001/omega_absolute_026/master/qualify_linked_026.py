"""End-to-end, independently spawned CLI runs for the two evidence-backed historical author-name panels."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from qualify_026 import all_files

HERE=Path(__file__).resolve().parent
PANELS={"kharkiv":(89503763,"KHARKIV","KOSMICHNA",1106,18),"pisochyn":(23297170,"PISOCHYN","POLTAVSKE SHOSE",2877,27)}
def cli(tool,*args,refused=False):
    p=subprocess.run([sys.executable,"-B",str(HERE/tool),*map(str,args)],capture_output=True,env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1"))
    if p.returncode!=0:
        if refused and b"REFUSED" in p.stderr:return True
        raise RuntimeError(p.stderr.decode(errors='replace')[-1200:])
    if refused:raise ValueError("incorrect acceptance of foreign binding")
    return json.loads(p.stdout)
def qualify(geos,h26,tx,work):
    work.mkdir(mode=0o700,exist_ok=False);summary={};opened={}
    for profile,(way,city,street,rd,edges) in PANELS.items():
        geo=geos/(profile+'-1.sqlite')
        r=[]
        for side in ("A","B"):
            gen=work/(profile+"-core-"+side+".NON_DRIVABLE")
            bound=work/(profile+"-bound-"+side+".NON_DRIVABLE")
            core=cli("format_factory_026.py","compile",geo,gen,"--way",way)
            pin=core["edition_sha256"]
            bound_a=(geo,h26,gen,tx,bound,"--parent-sha256",pin)
            result=cli("linked_search_026.py","historical-bind",*bound_a)
            bpin=result["edition_sha256"]
            args=[*bound_a,"--edition-sha256",bpin]
            yes=cli("linked_search_026.py","historical-query",*args,"--city",city,"--street",street)
            no=cli("linked_search_026.py","historical-query",*args,"--city",city,"--street",street+"Z")
            if len(yes["result"]["hits"])!=1 or yes["result"]["hits"][0]["historical_rd_slot"]!=rd or yes["result"]["hits"][0]["s7_current_slots"]!=edges or no["result"]["hits"]:raise ValueError("logical identity, S7 or negative search disagrees")
            r.append({"bound":result,"positive":yes,"negative":no,"core_files":all_files(gen),"bound_files":all_files(bound)})
            opened[profile]=(geo,h26,gen,tx,bound,pin,bpin)
        if r[0]!=r[1]:raise ValueError("private or public outputs of two clean chains differ")
        summary[profile]={**{k:r[0][k] for k in ('bound','positive','negative')},
                          "core_files":len(r[0]["core_files"]),"bound_files":len(r[0]["bound_files"]),"two_clean_chains_identical":True}
    # Exchange two independently legitimate bound products, with their correct SHA.
    g,h,pg,archive,_,ppin,_=opened['kharkiv']; other=opened['pisochyn']
    cli("linked_search_026.py","historical-query",g,h,pg,archive,other[4],"--parent-sha256",ppin,"--edition-sha256",other[6],"--city","KHARKIV","--street","KOSMICHNA",refused=True)
    return {"schema":"omega026-linked-search-qualification/v1","panels":summary,"correctly_pinned_foreign_bound_result_refused":True,
            "native_gates_promoted":0,"release":"BLOCKER 001 / NO_GO"}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('qualified_geometry_directory','historical_geometry','historical_transaction','new_private_workdir'):p.add_argument(k,type=Path)
    a=p.parse_args();print(json.dumps(qualify(*vars(a).values()),ensure_ascii=False,sort_keys=True,indent=2))
