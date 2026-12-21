"""Compare two independently verified owner editions without equating lab keys with OEM seams."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3

def rows_sha(left,right,query):
    h=hashlib.sha256()
    n=0
    for x,y in itertools.zip_longest(left.execute(query),right.execute(query)):
        if x!=y:
            raise ValueError("logical row drift")
        h.update((json.dumps(x,ensure_ascii=False,separators=(",",":"))+"\n").encode())
        n+=1
    return {"rows":n,"sha256":h.hexdigest()}

def open_db(path):
    return sqlite3.connect(path.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)

def compare(left,right):
    proofs=[json.loads((p/"BUILD.json").read_text()) for p in (left,right)]
    a,b=proofs
    if a["profile"]!=b["profile"] or a["geometry_sha256"]!=b["geometry_sha256"] or a["layout"]==b["layout"]:
        raise ValueError("expected A and B of one pinned source")
    con=[open_db(p/"slots.sqlite") for p in (left,right)]
    try:
        exact=dict(s5=rows_sha(*con,"SELECT key,way,a,b FROM s5 ORDER BY key"),
            held=rows_sha(*con,"SELECT * FROM holds ORDER BY key"),
            neutral_copy_identity=rows_sha(*con,"SELECT parcel,neutral_slot,key FROM seam_occurrences ORDER BY parcel,neutral_slot"))
        moved=0
        for x,y in zip(*[c.execute("SELECT key,panel,slot FROM s5 ORDER BY key") for c in con],strict=True):
            if x[0]!=y[0]:
                raise ValueError("edition key drift")
            moved+=x[1:]!=y[1:]
        if not moved:
            raise ValueError("no demonstrated physical reordering")
        return dict(profile=a["profile"],source_geometry_sha256=a["geometry_sha256"],
            exact_logical_tables=exact,physically_moved_s5=moved,
            variant_counts=[p["counts"] for p in proofs],
            variant_s4=[p["s4"] for p in proofs],
            variant_artifacts=[p["artifacts"] for p in proofs],
            scope="two independently read detached owner layouts, not a native seam or complete MP0")
    finally:
        for c in con:
            c.close()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("a",type=Path)
    p.add_argument("b",type=Path)
    a=p.parse_args()
    print(json.dumps(compare(a.a,a.b),sort_keys=True,ensure_ascii=False,indent=2))
