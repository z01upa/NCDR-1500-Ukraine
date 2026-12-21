"""Extract regional OSM objects on disk; no permission or geometry interpolation."""
import hashlib,json,os,sqlite3,tempfile
from contextlib import closing
from pathlib import Path

def ro(p): return Path(p).resolve().as_uri()+"?mode=ro&immutable=1"
def bound(b):
    if len(b)!=4 or not all(type(x)==int for x in b) or not (-1800000000<=b[0]<b[2]<=1800000000 and -900000000<=b[1]<b[3]<=900000000): raise ValueError("bbox needs minlon,minlat,maxlon,maxlat E7")
    return list(b)

def extract(idx,out,bbox,osm):
    """Node-seeded whole ways + touching restriction relations and their recursive descendants.
    Other parent relations and segments crossing without an in-box vertex are out of scope.
    Missing dependencies are kept as dangling references, never invented.
    """
    idx,out=Path(idx),Path(out);b=bound(bbox)
    if os.path.lexists(out):raise ValueError("refuse existing regional output")
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        dest=Path(td)/"regional.sqlite"
        with closing(sqlite3.connect(dest,uri=True)) as c:
            c.executescript(osm.SCHEMA)
            c.execute("ATTACH DATABASE ? AS src",(ro(idx),))
            parent=json.loads(c.execute("select value from src.manifest where key='receipt'").fetchone()[0])
            c.execute("CREATE TEMP TABLE keep(k TEXT,i INTEGER,PRIMARY KEY(k,i)) WITHOUT ROWID")
            c.execute("INSERT INTO keep SELECT kind,id FROM src.objects WHERE kind='node' AND lon_e7 BETWEEN ? AND ? AND lat_e7 BETWEEN ? AND ?",(b[0],b[2],b[1],b[3]))
            c.execute("""INSERT OR IGNORE INTO keep SELECT r.owner_kind,r.owner_id FROM src.refs r JOIN keep ON k=r.target_kind AND i=r.target_id WHERE r.owner_kind='way'""")
            # Only top-level transport restrictions touching the seed. Recursively retain ALL
            # referenced descendants including members outside the viewport in original order.
            c.execute("""INSERT OR IGNORE INTO keep SELECT r.owner_kind,r.owner_id FROM src.refs r JOIN src.objects o ON o.kind=r.owner_kind AND o.id=r.owner_id JOIN keep ON k=r.target_kind AND i=r.target_id WHERE o.kind='relation' AND (json_extract(o.tags,'$.type') LIKE 'restriction%' OR EXISTS(SELECT 1 FROM json_each(o.tags) WHERE key='restriction' OR key LIKE 'restriction:%'))""")
            while True:
                count=c.total_changes
                c.execute("INSERT OR IGNORE INTO keep SELECT r.target_kind,r.target_id FROM keep CROSS JOIN src.refs r ON r.owner_kind=k AND r.owner_id=i")
                if c.total_changes==count:break
            c.execute("INSERT INTO objects SELECT o.* FROM keep CROSS JOIN src.objects o ON o.kind=k AND o.id=i ORDER BY k,i")
            c.execute("INSERT INTO refs SELECT r.* FROM keep CROSS JOIN src.refs r ON r.owner_kind=k AND r.owner_id=i ORDER BY k,i,ordinal")
            # Content pin for the DERIVED dataset; not the raw national PBF SHA.
            digest=hashlib.sha256()
            for t,order in (("objects","kind,id"),("refs","owner_kind,owner_id,ordinal")):
                digest.update(t.encode());digest.update(osm.digest_rows(c,f"SELECT * FROM {t} ORDER BY {order}").encode())
            r=osm.finish(c,digest.hexdigest(),None,"derived-025",{"parent_source_sha256":parent["source_sha256"],"parent_index_sha256":parent["index_sha256"],"bbox_e7":b,"selection":"seed nodes; incident ways, touching restrictions, complete recursive referenced members if present","not_clipped_or_exhaustive_through_roads":True})
            lost=c.execute("SELECT count(*) FROM missing_references m JOIN src.objects o ON o.kind=m.target_kind AND o.id=m.target_id").fetchone()[0]
            if lost: raise ValueError("extract lost existing dependency")
            c.commit()
        os.link(dest,out)
    return {**r,"omitted_referenced_objects_present_in_parent":lost,"missing_already_in_parent":r["missing_refs"],"all_route_permissions_withheld":True}
