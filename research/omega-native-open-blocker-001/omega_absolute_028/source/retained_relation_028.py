"""Determine where the unresolved O27 road relation touches exact compiled city scopes."""
import argparse, collections, hashlib, importlib.util, json
import sqlite3, tempfile
from pathlib import Path
ROOT=Path("research/omega-native-open-blocker-001")
NAME="6447143"
OLD_PIN="073d3aceb2edd34b27b3a233adde7b83a1d8cc5754dfbd7b756e251dcee6bb31"

def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def evidence(base, input_dir, national, osm):
    old=base/ROOT/"omega_absolute_027"
    m=old/"SHA256-MANIFEST.txt"
    if sha(m)!=OLD_PIN:raise ValueError("wrong O27 manifest")
    pin={name.removeprefix("./"):h for h,name in [l.split("  ",1) for l in m.read_text().splitlines()]}
    r="source/RESIDUAL-REFERENCES-027.json"
    if sha(old/r)!=pin[r]:raise ValueError("wrong old residual witness")
    previous=json.loads((old/r).read_bytes())
    proof,=[z for z in previous["held_road_relations"]["entries"] if str(z["relation"])==NAME and not z["source_geometry_closed"]]
    src=base/ROOT/"omega_absolute_026/completion/geometry/source_closure_026.py"
    spec=importlib.util.spec_from_file_location("old_ordinary_osm",src)
    q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
    if sha(national)!=q.NATIONAL:raise ValueError("wrong dated national source")
    with tempfile.TemporaryDirectory(dir=input_dir) as td:
        td=Path(td)
        key=f"r{NAME}".encode()
        row=q.lookup(national,{key},osm,td,"relation-028")[key]
        seq=q.refs(*q.fields(row))
        ids={x for x in seq if x[:1]==b"w"}
        found=q.lookup(national,ids,osm,td,"route-ways-028")
        absent=ids-found.keys()
        if len(seq)!=proof["direct_occurrences"] or len(absent)!=proof["national_missing_unique"]["w"]:
            raise ValueError("previous source proof not reproduced")
    inputs={
        "union":previous_name(old,"multiregion-windows"),
        "kharkiv":previous_name(old,"kharkiv"),"pisochyn":previous_name(old,"pisochyn"),
        "dnipro":previous_name(old,"dnipro"),"kryvyi-rih":previous_name(old,"kryvyi-rih"),
    }
    rows={}
    way_ids=[int(x[1:]) for x in sorted(found)]
    marks=",".join("?" for _ in way_ids)
    for label,want in inputs.items():
        p=input_dir/(label+".sqlite")
        if sha(p)!=want:raise ValueError("physical source geometry different: "+label)
        with sqlite3.connect(p.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
            parts=list(db.execute("SELECT way_id,COUNT(*) FROM segments WHERE way_id IN ("+marks+") GROUP BY way_id",way_ids))
        rows[label]=dict(present_member_ways_with_compiled_geometry=len(parts),compiled_segments=sum(x[1] for x in parts))
    return dict(relation=NAME,typed_member_occurrences=len(seq),unavailable_ways_unique=len(absent),
                member_ways_present_in_national_source=len(found),compiled_scopes=rows,
                source_only=True,logical_permissions_granted=0,recovered_absent_objects=0,
                operational_routing=False,disposition="UNRESOLVED_WHOLE_RELATION; local geometry does not prove continuity")

def previous_name(old,profile):
    path=old/"master/REGIONAL-NATIVE-COMPILATION-027.json"
    items=json.loads(path.read_bytes())["qualified_new_profiles"][profile]
    return items["A"]["physical_fields"]["source_geometry_db_sha256"]

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("base",type=Path);p.add_argument("input_dir",type=Path);p.add_argument("national",type=Path);p.add_argument("--osm",default="osmium")
    args=p.parse_args()
    print(json.dumps(evidence(**vars(args)),sort_keys=True,indent=2))
