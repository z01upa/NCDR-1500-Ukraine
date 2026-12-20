"""Provenance-bound civil OSM source compiler and revision differ, no OEM authorization.

All raw XML goes through the immutable OMEGA 021 streaming intake. We materialize
a neutral object and segment layer, not a native routing graph. Stable OSM keys
are not proof that two extracts preserved the same tags or geometry.
"""
from __future__ import annotations
import argparse, collections, datetime as dt, hashlib, io, json, os, re, sys
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit

STATUS="BLOCKER 001 / NO_GO"
ROOT=Path("research/omega-native-open-blocker-001/omega_absolute_021/road")
COVERAGE={"geometry-only","object-history-slice","regional-extract","synthetic-control"}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def canonical(x):
    return (json.dumps(x,ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(",",":"))+"\n").encode()
def sha(raw): return hashlib.sha256(raw).hexdigest()
def stamp(s):
    if s is None:return None
    need(isinstance(s,str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z",s),"UTC date must be ISO timestamp with Z")
    return dt.datetime.fromisoformat(s[:-1]+"+00:00")
def scope(x):
    need(isinstance(x,dict) and set(x)=={"sha256","source_uri","snapshot_utc","coverage"},"invalid snapshot manifest")
    need(isinstance(x["sha256"],str) and re.fullmatch("[0-9a-f]{64}",x["sha256"]),"SHA-256 required")
    need(isinstance(x["source_uri"],str) and len(x["source_uri"])<=4096 and not any(ord(i)<32 for i in x["source_uri"]),"invalid source locator")
    u=urlsplit(x["source_uri"]);need(u.scheme in ("https","urn") and (u.hostname if u.scheme=="https" else u.path) and not u.username and not u.password,"public source locator required")
    need(x["coverage"] in COVERAGE,"explicit coverage required")
    stamp(x["snapshot_utc"])
def basepath(base21):
    if base21 is None:
        base21=os.environ.get("OMEGA021_BASE")
        if base21 is None:
            for pp in Path(__file__).resolve().parents:
                if (pp/ROOT/"osm_intake_021.py").is_file():base21=pp;break
    need(base21 is not None,"pass base21 or OMEGA021_BASE (exact OMEGA 021 checkout)")
    p=Path(base21).resolve()/ROOT
    # No module substitution; refuse both wrong on-disk recipe and a preloaded foreign module.
    for name,d in PINS.items():
        f=p/(name+".py")
        need(f.is_file() and sha(f.read_bytes())==d,"wrong historical source reader: "+name)
        obj=sys.modules.get(name)
        need(obj is None or Path(obj.__file__).resolve()==f.resolve(),"preloaded reader is from a different checkout")
    if str(p) not in sys.path:sys.path.insert(0,str(p))
    return Path(base21).resolve()
PINS={'scale_021': '1db1faa8ed04887000f849e227bad3be655a787df02a2c37801918506171fe10', 'osm_intake_021': 'ab8b80286f683eab6bedb3321280fea31d0e4a0f976af2f9edc857aa9ee5643c'}
class Sink:
    def __init__(self):self.rows={};self.committed=False
    def begin(self,source):self.rows={};self.committed=False
    def put(self,r):
        k=r["type"];i=r["id"];key=f"{k}/{i}"
        self.rows[key]=dict(kind=k,id=i,version=r["version"],timestamp=r["timestamp"],
            tags=r["tags"],refs=r.get("ordered_nodes",[]),members=r["members"],
            coords=r.get("coordinate_text"),source_key=key)
    def commit(self,receipt):self.committed=True
    def abort(self):self.rows={};self.committed=False
def sem(r):
    o={k:r[k] for k in ("tags","refs","members","coords")}
    if o["coords"] is not None:o["coords"]=[format(Decimal(v).normalize(),"f") for v in o["coords"]]
    return o
def refs(row):
    return [f"node/{i}" for i in row["refs"]]+[f"{k}/{i}" for k,i,_ in row["members"]]
def evidence(rows,manifest):
    gaps=[]; segs=[]; counts=collections.Counter()
    def gap(k,code,detail):
        gaps.append(dict(subject=k,code=code,detail=detail));counts[code]+=1
    if manifest["snapshot_utc"] is None:gap("snapshot","NO_SNAPSHOT_DATE","No upstream as-of date supplied; no currentness assertion.")
    if manifest["coverage"] in ("object-history-slice","geometry-only"):gap("snapshot","EXTRACT_COVERAGE_LIMIT",manifest["coverage"])
    gap("snapshot","ROAD_ACCESS_UNVERIFIED","No assertion of current public motor-vehicle access or complete restriction coverage.")
    if manifest["coverage"]=="geometry-only":gap("snapshot","TAGS_PROJECTED","A bounded geometry extract may omit even revision-identical restrictions.")
    gap("snapshot","OEM_RULES_NOT_PROVED","No promotion from source semantics to an OEM movement permission.")
    end=stamp(manifest["snapshot_utc"])
    for key,r in sorted(rows.items()):
        t=stamp(r["timestamp"])
        need(t is None or end is None or t<=end,"object timestamp later than declared snapshot")
        for ref in sorted({x for x in refs(r) if x not in rows}):
            gap(key,"MISSING_REFERENCE",ref)
        tag=r["tags"]
        if r["kind"]=="way" and "highway" in tag:
            ids=r["refs"];occ=collections.Counter(tuple(sorted((a,b))) for a,b in zip(ids,ids[1:]))
            for j,(a,b) in enumerate(zip(ids,ids[1:])):
                pair=tuple(sorted((a,b)));unique=occ[pair]==1 and a!=b
                sid=f"{key}/{pair[0]}:{pair[1]}"+("" if unique else f"/ordinal:{j}")
                ca=rows.get(f"node/{a}",{}).get("coords");cb=rows.get(f"node/{b}",{}).get("coords")
                segs.append(dict(key=sid,way=key,ordinal=j,nodes=[a,b],geometry=[ca,cb],unique_pair=unique,
                    geometry_complete=ca is not None and cb is not None and any(Decimal(x)!=Decimal(y) for x,y in zip(ca,cb)),native_permission=False))
                if not unique:gap(sid,"AMBIGUOUS_SEGMENT_OCCURRENCE","Repeated unordered pair or self-loop; do not rebind across revisions.")
        if r["kind"]=="relation":
            if tag.get("type","").startswith("restriction") or any(k.split(":")[0]=="restriction" for k in tag):
                ms=r["members"];roles=[(k,role) for k,_,role in ms]
                if any(role=="via" and k=="way" for k,role in roles): code="ORDERED_VIA_WAY"
                elif roles!=[("way","from"),("node","via"),("way","to")]:code="OTHER_RESTRICTION_SHAPE"
                elif tag.get("restriction","").startswith("only_"):code="MANDATORY_POINT"
                elif tag.get("restriction","").startswith("no_"):code="PROHIBITORY_POINT"
                else:code="OTHER_RESTRICTION_VALUE"
                gap(key,code,"Preserved verbatim; geometry/incidence alone does not implement this condition.")
        for k,v in sorted(tag.items()):
            parts=set(k.split(":"))
            if k=="highway" or k in ("name","ref","source","type") or k=="restriction":continue
            if "conditional" in parts or k.startswith("restriction:"):code="SCOPED_OR_CONDITIONAL"
            elif "oneway" in parts:code="DIRECTION"
            elif "barrier" in parts:code="BARRIER"
            elif parts & {"vehicle","motorcar","motor_vehicle","access","hgv"}:code="ACCESS"
            elif parts & {"layer","bridge","tunnel","level","covered"}:code="GRADE_OR_STRUCTURE"
            elif k.startswith(("max","min")):code="DIMENSION_OR_SPEED"
            else:code="UNCLASSIFIED_OR_NONROUTING"
            gap(key,code,{"tag":k,"value":v})
    return segs,gaps,dict(sorted(counts.items()))
def parse_snapshot(raw,manifest,*,base21=None):
    scope(manifest)
    need(type(raw) is bytes and sha(raw)==manifest["sha256"],"source digest mismatch")
    base=basepath(base21)
    from osm_intake_021 import ingest_snapshot
    sink=Sink(); orig=ingest_snapshot(base,io.BytesIO(raw),manifest["sha256"],sink)
    need(sink.committed,"source receipt not committed")
    rows=dict(sorted(sink.rows.items()));segments,gaps,counts=evidence(rows,manifest)
    gaps.sort(key=lambda a:(a["subject"],a["code"],canonical(a["detail"])))
    geometry=[s for s in segments if s["geometry_complete"] and s["unique_pair"]]
    summary=dict(schema="omega022-neutral-source-result-v1",source_sha256=manifest["sha256"],objects=orig["object_counts"],
        records_sha256=sha(canonical(rows)),segments=len(segments),complete_unique_geometry_segments=len(geometry),
        segment_sha256=sha(canonical(segments)),gap_counts=counts,source_date_supplied=manifest["snapshot_utc"] is not None,
        source_time_verified_current=False,unresolved_unique_source_references=orig["unresolved_unique_source_references"],
        native_permissions=0,real_mp0_created=False,real_route_created=False,status=STATUS)
    return dict(schema="omega022-evidence-snapshot-v1",manifest=dict(manifest),records=rows,segments=segments,gaps=gaps,summary=summary)
def diff_snapshots(old,new):
    """Identity/content delta, not a time-order claim unless both as-of times exist."""
    a,b=old["records"],new["records"];both=sorted(a.keys()&b.keys())
    changes={};regress=[];conflicts=[];fielddelta={};same=0
    for k in both:
        x,y=a[k],b[k]; dx,dy=sem(x),sem(y)
        fields=sorted(f for f in dx if dx[f]!=dy[f])
        if y["version"]<x["version"]:regress.append(k)
        if fields:
            fielddelta[k]=fields
            changed_tags=sorted(t for t in x["tags"].keys()|y["tags"].keys() if x["tags"].get(t)!=y["tags"].get(t))
            changes[k]=dict(old_version=x["version"],new_version=y["version"],fields=fields,changed_tags=changed_tags)
            if x["version"]==y["version"]:conflicts.append(k)
        elif x["version"]!=y["version"] or x["timestamp"]!=y["timestamp"]:
            changes[k]=dict(old_version=x["version"],new_version=y["version"],fields=["metadata"],changed_tags=[])
        else:same+=1
    added=sorted(b.keys()-a.keys());removed=sorted(a.keys()-b.keys())
    # Direct dependencies point upward: a node changes its ways and their relations,
    # a relation's edit invalidates the policies on its old AND new member objects.
    parents=collections.defaultdict(set); policies=set()
    for rows in (a,b):
        for k,r in rows.items():
            for ref in refs(r):parents[ref].add(k)
    affected=set(added+removed+list(changes));todo=list(affected)
    while todo:
        k=todo.pop()
        for par in parents.get(k,()):
            if par not in affected:affected.add(par);todo.append(par)
    for k in affected:
        if k.startswith("relation/"):
            for rows in (a,b):
                if k in rows:policies.update(refs(rows[k]))
    oldseg={s["key"]:s for s in old["segments"]};newseg={s["key"]:s for s in new["segments"]}
    shared=sorted(oldseg.keys()&newseg.keys())
    stable=[k for k in shared if oldseg[k]["unique_pair"] and newseg[k]["unique_pair"]]
    def physical(s):
        geom=[None if point is None else [Decimal(v) for v in point] for point in s["geometry"]]
        return (s["ordinal"],geom,s["nodes"])
    rebound=[k for k in stable if physical(oldseg[k])!=physical(newseg[k])]
    ot,nt=stamp(old["manifest"]["snapshot_utc"]),stamp(new["manifest"]["snapshot_utc"])
    return dict(schema="omega022-semantic-difference-v1",before_sha256=old["manifest"]["sha256"],after_sha256=new["manifest"]["sha256"],
        membership_scope="added/removed from the supplied extracts; not observed database creation/deletion",
        relative_asof="unknown" if ot is None or nt is None else ("newer" if nt>ot else "older" if nt<ot else "equal"),
        unchanged=same,added=added,removed=removed,changed=changes,version_regression=regress,
        same_version_different_content=conflicts,affected_objects=sorted(affected),affected_policy_members=sorted(policies),
        stable_unique_segment_keys=stable,changed_geometry_orientation_or_index=rebound,
        added_segment_keys=sorted(newseg.keys()-oldseg.keys()),removed_segment_keys=sorted(oldseg.keys()-newseg.keys()),
        nonunique_segment_occurrences_not_rebound=sorted(set(shared)-set(stable)),native_permissions=0,status=STATUS)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--base21",required=True);p.add_argument("--full",action="store_true");p.add_argument("source");p.add_argument("manifest");p.add_argument("--compare",nargs=2,metavar=("SOURCE","MANIFEST"));a=p.parse_args()
    def load(src,m):return parse_snapshot(Path(src).read_bytes(),json.loads(Path(m).read_text()),base21=a.base21)
    x=load(a.source,a.manifest)
    print(canonical(diff_snapshots(x,load(*a.compare)) if a.compare else x if a.full else x["summary"]).decode(),end="")
if __name__=="__main__":main()
