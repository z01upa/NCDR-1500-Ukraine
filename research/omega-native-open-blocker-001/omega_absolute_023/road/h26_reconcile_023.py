"""One independent O22 raw-XML replay versus O23 SQL records; public aggregate only."""
import argparse,hashlib,json,sqlite3,sys
from pathlib import Path
from osm_index_023 import canon

def audit(base,archive,db):
    p=Path(base)/"research/omega-native-open-blocker-001/omega_absolute_022/road"
    sys.path.insert(0,str(p))
    import h26_road_ledger_022
    original=json.loads((p/"H26-ROAD-LEDGER-022.json").read_bytes())
    cx=sqlite3.connect(Path(db).resolve().as_uri()+"?mode=ro",uri=True)
    try:
        cx.execute("create temp table seen(kind text,id integer,primary key(kind,id)) without rowid")
        class Sink:
            def write(self,b):
                row=json.loads(b);k,i=row["typed_key"].split("/");i=int(i)
                cx.execute("insert into seen values(?,?)",(k,i))
                actual=cx.execute("select version,stamp,tags from objects where kind=? and id=?",(k,i)).fetchone()
                if not actual:raise ValueError("source record absent")
                refs=list(cx.execute("select target_kind,target_id,role from refs where owner_kind=? and owner_id=? order by ordinal",(k,i)))
                q=dict(row,version=None if actual[0] is None else str(actual[0]),timestamp=actual[1],
                    tags=json.loads(actual[2]),ordered_nodes=[r[1] for r in refs] if k=='way' else [],
                    ordered_members=refs if k=='relation' else [])
                if (canon(q)+"\n").encode()!=b:raise ValueError("different tags, version, timestamp or ordered references")
        independent=h26_road_ledger_022.compile_ledger(base,archive,Sink())
        if independent!=original:raise ValueError("legacy replay mismatch")
        n=cx.execute("select count(*) from seen").fetchone()[0]
        if n!=original["record_count"]:raise ValueError("historical count mismatch")
        return dict(replayed_022_exact=True,matched_unique_source_records=n,
            old_input_order_sha256=independent["private_ledger_sha256"],
            matching_fields=["typed ID","all tags","version","timestamp","ordered references including relation roles"],
            note="Raw source is a union of two runs. O23 canonical sorted digest is intentionally order-independent.")
    finally:cx.close()
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("base","archive","db"):p.add_argument(k,type=Path)
    a=p.parse_args();print(json.dumps(audit(a.base,a.archive,a.db),sort_keys=True,indent=2))

