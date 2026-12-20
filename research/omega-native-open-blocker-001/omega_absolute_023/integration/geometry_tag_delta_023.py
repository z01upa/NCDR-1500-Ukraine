"""Compare two exact source indices without interpreting changed tags as driving permissions."""
from collections import Counter
from contextlib import closing
from itertools import zip_longest
from pathlib import Path
import argparse,json,sqlite3

def compare_indices(left,right,*,expected_left,expected_right):
    path=lambda p:Path(p).resolve(strict=True).as_uri()+"?mode=ro&immutable=1"
    with closing(sqlite3.connect(path(left),uri=True)) as c:
        c.execute("ATTACH DATABASE ? AS other",(path(right),))
        c.execute("PRAGMA temp_store=FILE")
        scopes={}
        for alias,expected in (("main",expected_left),("other",expected_right)):
            row=json.loads(c.execute("SELECT value FROM "+alias+".manifest WHERE key='receipt'").fetchone()[0])
            if row["source_sha256"]!=expected:raise ValueError("unexpected source receipt in "+alias)
            scopes[alias]={"source_sha256":row["source_sha256"],"logical_index_sha256":row["index_sha256"]}
        def way_nodes(alias,i):
            # Compare the complete ordered node identities AND exact E7 coordinates, not only a way ID,
            # bounding box or reference counts. Missing nodes prevent an equivalence claim.
            return c.execute("SELECT r.ordinal,r.target_id,n.lon_e7,n.lat_e7 FROM "+alias+".refs r LEFT JOIN "+
             alias+".objects n ON n.kind='node' AND n.id=r.target_id WHERE r.owner_kind='way' AND r.owner_id=? "+
             "AND r.target_kind='node' ORDER BY r.ordinal",(i,))
        def way_grade(i):
            n=0
            for a,b in zip_longest(way_nodes("main",i),way_nodes("other",i)):
                if a is None or b is None:return "CHANGED_OR_UNPROVEN"
                if any(x is None for x in a+b):return "INCOMPLETE"
                if a!=b:return "CHANGED_OR_UNPROVEN"
                n+=1
            return "SAME_IDENTITY_AND_GEOMETRY" if n>=2 else "INCOMPLETE"
        nshared=dict(c.execute("SELECT a.kind,count(*) FROM main.objects a JOIN other.objects b "+
                    "ON b.kind=a.kind AND b.id=a.id GROUP BY a.kind"))
        stats=Counter(); losskeys=Counter(); gainkeys=Counter(); changed=Counter()
        for k,i,j0,j1,x0,y0,x1,y1 in c.execute("SELECT a.kind,a.id,a.tags,b.tags,a.lon_e7,a.lat_e7,b.lon_e7,b.lat_e7 "+
                "FROM main.objects a JOIN other.objects b ON b.kind=a.kind AND b.id=a.id WHERE a.tags!=b.tags"):
            t0,t1=json.loads(j0),json.loads(j1); lost=set(t0)-set(t1); gained=set(t1)-set(t0)
            stats[k+":all_tag_differences"]+=1
            if k=="node": grade="SAME_IDENTITY_AND_GEOMETRY" if (x0,y0)==(x1,y1) else "CHANGED_OR_UNPROVEN"
            elif k=="way":grade=way_grade(i)
            else:grade="RELATION_GEOMETRY_NOT_ASSESSED"
            stats[k+":"+grade+":different_tags"]+=1
            for nm,keys,dest in (("only_left",lost,losskeys),("only_right",gained,gainkeys),
                                  ("different_values",{z for z in set(t1)&set(t0) if t1[z]!=t0[z]},changed)):
                if keys:
                    stats[k+":"+grade+":"+nm]+=1
                    if grade=="SAME_IDENTITY_AND_GEOMETRY":
                        for key in keys:dest[key]+=1
        return {"schema":"omega023/change-on-identical-geometry-v1","source_scope":scopes,
                "common_typed_objects":nshared,"counts":dict(sorted(stats.items())),
                "tag_keys_only_left_on_same_geometry":dict(sorted(losskeys.items())),
                "tag_keys_only_right_on_same_geometry":dict(sorted(gainkeys.items())),
                "tag_keys_with_different_values_on_same_geometry":dict(sorted(changed.items())),
                "mismatched_coverage_not_global_edit_history":True,"chronology_asserted":False,"driving_allowed":False}
if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    for x in ("left","right","expected-left","expected-right"):ap.add_argument("--"+x,required=True)
    a=ap.parse_args()
    print(json.dumps(compare_indices(a.left,a.right,expected_left=a.expected_left,expected_right=a.expected_right),indent=2,sort_keys=True))

