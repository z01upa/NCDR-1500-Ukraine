"""Build a private conservative source ledger, not a permission or map resource."""
import argparse, collections, hashlib, json, os, tempfile, zipfile
from pathlib import Path
from osm_source_022 import STATUS,basepath,canonical,need

def compile_ledger(base,archive,out=None):
    basepath(base)
    import h26_points_021 as h
    with Path(archive).open("rb") as f:need(hashlib.file_digest(f,"sha256").hexdigest()==h.ZIP,"wrong H26 inputs")
    incidence=set();counts=collections.Counter();flags=collections.Counter();digest=hashlib.sha256()
    keys={"oneway","barrier","access","motor_vehicle","motorcar","vehicle","maxheight","maxweight","maxwidth","maxlength","maxspeed","tunnel","bridge","layer","conditional"}
    with zipfile.ZipFile(archive) as z:
        with z.open("DUAL-SOURCE.osm") as f:need(hashlib.file_digest(f,"sha256").hexdigest()==h.OSM,"wrong OSM source")
        def mark(e):
            if e.tag=="way" and any(t.get("k")=="highway" for t in e.findall("tag")):
                incidence.update(int(n.get("ref")) for n in e.findall("nd"))
        h.stream(z,mark)
        def emit(e):
            tags={t.get("k"):t.get("v") for t in e.findall("tag")}
            kind=e.tag;i=int(e.get("id"));parts={p for k in tags for p in k.split(":")}
            # All tags retained on every road and every tagged node incident to a road;
            # also retain standalone vehicle/barrier features and restriction relations.
            if kind=="way" and "highway" in tags:role="highway_way"
            elif kind=="node" and i in incidence and tags:role="tagged_incident_node"
            elif kind=="relation" and (tags.get("type","").startswith("restriction") or "restriction" in parts):role="restriction_relation"
            elif parts & keys:role="other_explicit_transport_feature"
            else:return
            counts[role]+=1
            for k in parts & keys:flags[k]+=1
            row=dict(typed_key=f"{kind}/{i}",version=e.get("version"),timestamp=e.get("timestamp"),capture=role,tags=tags,
                     ordered_nodes=[int(n.get("ref")) for n in e.findall("nd")],
                     ordered_members=[[n.get("type"),int(n.get("ref")),n.get("role")] for n in e.findall("member")],
                     disposition="RETAIN_SOURCE_WITHHOLD_NATIVE_PERMISSION")
            b=canonical(row);digest.update(b)
            if out is not None:out.write(b)
        h.stream(z,emit)
    return dict(schema="omega022-road-policy-source-preservation-v1",source_sha256=h.OSM,status=STATUS,
        recorded_scope="All highway ways, tagged nodes referenced by them, turn restrictions and other explicitly recognized transport features; never infer completeness outside source.",
        records_by_scope=dict(sorted(counts.items())),record_count=sum(counts.values()),typed_tags_present_on_records=dict(sorted(flags.items())),
        private_ledger_sha256=digest.hexdigest(),derived_current_permissions=0,protected_editions_written=False)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("base21");p.add_argument("archive");p.add_argument("--private-ledger",type=Path);a=p.parse_args()
    if not a.private_ledger:r=compile_ledger(a.base21,a.archive)
    else:
        with tempfile.NamedTemporaryFile(dir=a.private_ledger.parent) as f:
            r=compile_ledger(a.base21,a.archive,f);f.flush();os.link(f.name,a.private_ledger)
    print(json.dumps(r,sort_keys=True,indent=2))
