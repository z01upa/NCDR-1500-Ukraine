"""Offline reproduction from de-identified dated revision selections, no network.

Cache contains original tag maps, ordered refs and selected object timestamps.
Coordinate values for the two historical nodes are bound to hashes and come
from the frozen, previously-public MF002 archive; no new coordinates published.
"""
import argparse, json
from pathlib import Path
from xml.etree import ElementTree as E
from osm_source_022 import sha,canonical,need,parse_snapshot,diff_snapshots
from replay_source_022 import KPATH,KPIN,OBJECTS,TIMES,URL,history,materialize
def acquisition(private_dir):
    h=history(private_dir);out=[]
    for t in TIMES:
        raw=materialize(h,t);objects=[]
        for e in E.fromstring(raw):
            attr=dict(e.attrib);node=None
            if e.tag=="node":
                node=sha(canonical([attr.pop("lon"),attr.pop("lat")]))
            objects.append(dict(kind=e.tag,attr=attr,archive_node_coordinate_sha256=node,
                children=[dict(kind=ch.tag,attr=ch.attrib) for ch in e]))
        out.append(dict(snapshot_utc=t,source_sha256=sha(raw),objects=objects))
    return dict(schema="omega022-history-evidence-cache-v1",source_transport_sha256=OBJECTS,
        attribution="© OpenStreetMap contributors, ODbL 1.0; selected historic objects only",snapshots=out)
def iter_slices(base,cache):
    need(cache["source_transport_sha256"]==OBJECTS,"unrecognized source transport hashes")
    expected=json.loads((Path(__file__).parent/"REAL-OSM-022.json").read_bytes())
    need([(r["snapshot_utc"],r["source_sha256"]) for r in cache["snapshots"]]==[(r["as_of"],r["source_sha256"]) for r in expected["as_of"]],"foreign snapshot cache/date order")
    path=Path(base)/KPATH;araw=path.read_bytes();need(sha(araw)==KPIN,"not canonical archive")
    ax=E.fromstring(araw)
    for snap in cache["snapshots"]:
        t=snap["snapshot_utc"];x=E.Element("osm",{"version":"0.6","generator":"OMEGA 022 exact OSM history control"})
        for rec in snap["objects"]:
            kind=rec["kind"];a=rec["attr"];attrs={k:a[k] for k in ("id","version","timestamp")}
            if kind=="node":
                historical=ax.find("node[@id='"+a["id"]+"']")
                need(historical is not None and historical.get("version")==a["version"],"historical node identity mismatch")
                xy=[historical.get("lon"),historical.get("lat")];need(sha(canonical(xy))==rec["archive_node_coordinate_sha256"],"historical coordinate evidence mismatch")
                attrs.update(lat=xy[1],lon=xy[0])
            e=E.SubElement(x,kind,attrs)
            for ch in rec["children"]:E.SubElement(e,ch["kind"],dict(sorted(ch["attr"].items())))
        raw=E.tostring(x,encoding="utf-8",xml_declaration=True)
        need(sha(raw)==snap["source_sha256"],"canonical history slice hash differs")
        yield t,raw
def replay(base,cache):
    times=[parse_snapshot(raw,dict(source_uri=URL+"way/117851472/history",sha256=sha(raw),snapshot_utc=t,coverage="object-history-slice"),base21=base) for t,raw in iter_slices(base,cache)]
    need(tuple(x["manifest"]["snapshot_utc"] for x in times)==TIMES,"date order differs")
    expect=json.loads((Path(__file__).parent/"REAL-OSM-022.json").read_bytes())
    need([dict(as_of=x["manifest"]["snapshot_utc"],**x["summary"]) for x in times]==expect["as_of"],"offline decoded proof mismatch")
    for a,b,k in zip(times,times[1:],("maxheight","surface")):
        d=diff_snapshots(a,b);need(d["changed"]["way/117851472"]["changed_tags"]==[k],"offline source change differs")
    return dict(canonical_history_snapshots=3,official_asof_receipts_match=True,independent_current_download=False,native_permissions=0)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("base21");p.add_argument("--from-private-histories")
    a=p.parse_args()
    if a.from_private_histories:x=acquisition(a.from_private_histories)
    else:x=replay(a.base21,json.loads((Path(__file__).parent/"OSM-HISTORY-CACHE-022.json").read_bytes()))
    print(json.dumps(x,ensure_ascii=False,sort_keys=True,indent=2))
