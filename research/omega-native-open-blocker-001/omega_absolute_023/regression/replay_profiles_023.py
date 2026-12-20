#!/usr/bin/env python3
"""Compare all 12 physical baseline profiles through the v1.4 lab CLI."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import argparse
import json
import os
import subprocess
import sys

p=argparse.ArgumentParser(description=__doc__)
for x in ("cli","base21","hist","out","expected"):
    p.add_argument(x,type=Path)
q=p.parse_args()
q.out.mkdir(parents=False,mode=0o700)
refs=json.loads(q.expected.read_bytes())["profiles"]
def run(args, seed):
    c=[sys.executable,"-B",str(q.cli),"lab","--base21",str(q.base21),"--"]
    for n in range(20,15,-1):
        c.extend([f"--base{n}",str(q.hist/f"r{n}")])
    r=subprocess.run([*c,*map(str,args)],capture_output=True,timeout=400,env={**os.environ,"PYTHONHASHSEED":str(seed)})
    if r.returncode:
        raise RuntimeError(r.stderr.decode())
    return json.loads(r.stdout)
rows={}
for name,ref in sorted(refs.items()):
    template,_,count=name.partition("-")
    inp=q.out/f"{name}-input"
    run(["seed","--template",template,"--inputs",inp]+(["--parcels",count] if count else []),103)
    a,b=(q.out/f"{name}-{n}.NON_DRIVABLE" for n in (103,811))
    with ThreadPoolExecutor(max_workers=2) as workers:
        jobs=[workers.submit(run,["build","--inputs",inp,"--store",store],seed) for store,seed in ((a,103),(b,811))]
        runs=[f.result() for f in jobs]
    assert all(row["generation"]==ref["generation"] for row in runs),name
    compare=run(["compare","--store",a,"--other",b,"--strict-twins"],103)
    assert (compare["identical"] and compare["identical_bytes"]==ref["bytes"] and compare["after_files"]==ref["files"]),name
    rows[name]=ref
assert len(rows)==12 and sum(r["files"] for r in rows.values())==838
print(json.dumps(dict(scope="v1.4 held lab wrapper, no physical or live OEM claim",seeds=[103,811],profiles=rows,
                      total_files_each=838),sort_keys=True,indent=2))
