"""Stream an independent comparison of two O25 neutral physical editions."""
import argparse
import hashlib
from itertools import zip_longest
import json
from pathlib import Path
import sqlite3

SQL = {
    "segments": "SELECT * FROM segments ORDER BY key",
    "policies": "SELECT * FROM policies ORDER BY kind,id,rule",
    "restrictions": "SELECT * FROM restrictions ORDER BY id",
    "members": "SELECT * FROM members ORDER BY relation_id,ordinal",
    "physical_by_logical_key_and_tile":
        "SELECT physical.key,p.x,p.y,physical.copy FROM physical JOIN parcels p ON p.id=physical.parcel ORDER BY physical.key,p.x,p.y",
}

def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def compare(left, right):
    cons = [sqlite3.connect(Path(x).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) for x in (left,right)]
    try:
        a,b = cons
        m,n = [dict(c.execute("SELECT k,v FROM meta")) for c in cons]
        if m["source_sha256"] != n["source_sha256"] or m["layout"] == n["layout"]:
            raise ValueError("expected two physical layouts of identical source")
        exact = {}
        for name,q in SQL.items():
            h=hashlib.sha256()
            count=0
            for x,y in zip_longest(a.execute(q),b.execute(q)):
                if x != y:
                    raise ValueError("logical mismatch in "+name)
                h.update(json.dumps(x,ensure_ascii=False,separators=(",",":")).encode("utf-8")+b"\n")
                count+=1
            exact[name]={"count":count,"sha256":h.hexdigest()}
        q="SELECT f.key,p.x,p.y,f.parcel,f.slot FROM physical f JOIN parcels p ON p.id=f.parcel ORDER BY f.key,p.x,p.y"
        changed=0
        for x,y in zip(a.execute(q),b.execute(q),strict=True):
            if x[:3]!=y[:3]:
                raise ValueError("physical tile membership changed")
            changed += x[3:]!=y[3:]
        if not changed:
            raise ValueError("no demonstrated physical change")
        return dict(source_sha256=m["source_sha256"],left_sha256=sha(left),right_sha256=sha(right),
            layouts=[m["layout"],n["layout"]],logical_rows_equal=exact,
            changed_neutral_physical_keys=changed, scope="O25 neutral layout; not a complete Siemens MP0", drivable=False)
    finally:
        for c in cons: c.close()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("left"); p.add_argument("right")
    args=p.parse_args()
    print(json.dumps(compare(args.left,args.right),indent=2,sort_keys=True))
