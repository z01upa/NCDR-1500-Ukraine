#!/usr/bin/env python3
"""Measure one real v1.4 CLI build/verify subprocess. Does not copy unapproved input data."""
import argparse
import json
from pathlib import Path
import resource
import subprocess
import sys
import time

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("cli",type=Path);p.add_argument("source",type=Path)
p.add_argument("manifest",type=Path);p.add_argument("store",type=Path)
p.add_argument("--block",default=1048576,type=int)
q=p.parse_args()
c=[sys.executable,"-B",str(q.cli)]
when=time.perf_counter()
a=json.loads(subprocess.check_output([*c,"build","--source",str(q.source),"--manifest",str(q.manifest),"--store",str(q.store),"--block",str(q.block)]))
ms=round(1000*(time.perf_counter()-when))
rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
b=json.loads(subprocess.check_output([*c,"verify","--store",str(q.store),"--block",str(q.block)]))
if not b["all_objects_rehashed"] or b["generation"]!=a["generation"]:
    raise ValueError("independent store verification differs")
size=sum(f.stat().st_size for f in q.store.rglob("*") if f.is_file())
print(json.dumps(dict(schema="omega023-real-cli-measurement",block=q.block,
    build_ms=ms,peak_child_rss_kib=rss,store_file_bytes=size,
    receipt=a,verify_all=b["all_objects_rehashed"]),sort_keys=True,indent=2))
