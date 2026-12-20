"""Actual source-history replay. Prints aggregate receipts, no real route/coordinates."""
import argparse, json, xml.etree.ElementTree as ET
from pathlib import Path
from osm_source_022 import parse_snapshot,diff_snapshots,sha,stamp,canonical,need

BASE="0d7d9257dcc30aa00804a17d05b9c884ec55e854"
KPATH="research/omega-native-open-blocker-001/map_factory_002/Kharkiv-Kosmichna-MF002.osm"
KPIN="449d190e21106bb4521faeee3c21f88fb68e0dd0edbe88738e405d54c8d2b656"
OBJECTS={"way/117851472":"7596d35449a4db46b4674e5e25001f7b5b9cc9ac9c95aa93e0e4a36a46b25263","node/1326651068":"7ac9f1aa69c24972c93dba6f0b53bd5cbe0bb60754e6e35970ece06ebab5e600","node/1326651008":"78448867c81d1cf337ac31b830b3e0a41c4206dd616a77a2d0869dfc65d484a0"}
TIMES=("2021-12-15T10:06:38Z","2024-08-23T19:39:46Z","2024-08-23T19:40:22Z")
URL="https://api.openstreetmap.org/api/0.6/"
def history(directory):
    out={}
    for key,pin in OBJECTS.items():
        k,i=key.split("/")
        raw=(Path(directory)/(f"{k}-{i}-history.xml")).read_bytes()
        need(sha(raw)==pin,"history transport changed for "+key+"; do not silently accept another snapshot")
        root=ET.fromstring(raw)
        need(root.tag=="osm" and root.get("version")=="0.6","wrong history XML")
        rows=list(root)
        need(all((r.tag,r.get("id"),r.get("visible"))==(k,i,"true") for r in rows),"mixed or invisible history")
        need([int(r.get("version")) for r in rows]==list(range(1,len(rows)+1)),"incomplete control history")
        ts=list(map(lambda r:stamp(r.get("timestamp")),rows));need(ts==sorted(ts),"time order lost")
        out[key]=rows
    return out
def materialize(history,asof):
    upper=stamp(asof);root=ET.Element("osm",{"version":"0.6","generator":"OMEGA 022 exact OSM history control"})
    for key,items in sorted(history.items()):
        active=[r for r in items if stamp(r.get("timestamp"))<=upper];need(bool(active),"before control node existed")
        r=active[-1];e=ET.SubElement(root,r.tag,{k:r.attrib[k] for k in ("id","version","timestamp","lat","lon") if k in r.attrib})
        # Drop only personal/account metadata. Preserve complete tag map & source reference order.
        for ch in r:
            need(ch.tag in {"tag","nd"} and not list(ch),"unexpected historical field")
            ET.SubElement(e,ch.tag,dict(sorted(ch.attrib.items())))
    return ET.tostring(root,encoding="utf-8",xml_declaration=True)
def run(base,directory):
    p=Path(base)/KPATH;kraw=p.read_bytes();need(sha(kraw)==KPIN,"different archive")
    kr=parse_snapshot(kraw,dict(source_uri=f"https://github.com/z01upa/NCDR-1500-Ukraine/blob/{BASE}/{KPATH}",sha256=KPIN,snapshot_utc=None,coverage="geometry-only"),base21=base)
    histories=history(directory);slices=[]
    for t in TIMES:
        raw=materialize(histories,t);x=parse_snapshot(raw,dict(source_uri=URL+"way/117851472/history",sha256=sha(raw),snapshot_utc=t,coverage="object-history-slice"),base21=base)
        need(len(x["segments"])==1 and x["summary"]["complete_unique_geometry_segments"]==1,"missing real source geometry")
        slices.append(x)
    delta=[]
    for a,b,expect in zip(slices,slices[1:],("maxheight","surface")):
        d=diff_snapshots(a,b)
        need(list(d["changed"])==["way/117851472"] and d["changed"]["way/117851472"]["changed_tags"]==[expect],"actual source edit drift")
        need(len(d["stable_unique_segment_keys"])==1 and not d["changed_geometry_orientation_or_index"] and not d["added"] and not d["removed"],"real occurrence failure")
        delta.append(dict(stable_segment_key_count=1,rebound_geometry=0,affected_typed_objects=len(d["affected_objects"]),**d["changed"]["way/117851472"]))
    real=slices[-1]
    original=real["records"]["way/117851472"];archive=kr["records"]["way/117851472"]
    d=diff_snapshots(kr,real);w=d["changed"]["way/117851472"]
    need(original["refs"]==archive["refs"] and archive["version"]==original["version"]==7 and w["fields"]==["tags"] and w["changed_tags"]==["maxheight","surface","tunnel"],"same-version negative control failed")
    need(all(kr["records"][k]["coords"]==r["coords"] for k,r in real["records"].items() if k.startswith("node/")),"unmatched real geometry")
    need(d["same_version_different_content"]==["way/117851472"],"unexpected source content")
    return dict(schema="omega022-measured-versioned-civil-source-v1",sources={k:dict(url=URL+k+"/history",transport_sha256=v) for k,v in OBJECTS.items()},
        date_basis="As-of slices of exactly three versioned objects; not an area snapshot or current restriction survey.",
        archive=kr["summary"],as_of=[dict(as_of=x["manifest"]["snapshot_utc"],**x["summary"]) for x in slices],
        measured_version_diffs=delta,same_version_projection_counterexample=dict(source_key="way/117851472",version=7,
            exact_node_order_and_coordinates=True,source_tags=original["tags"],archived_tags=archive["tags"],absent_in_projection=w["changed_tags"],
            interpretation="Same version and geometry are insufficient proof of preserved source semantics."),
        protected_H26_modified=False,native_projection=False,current_motor_access_proved=False,local_road_write=False,status="BLOCKER 001 / NO_GO")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("base21");p.add_argument("private_history_dir");a=p.parse_args()
    print(json.dumps(run(a.base21,a.private_history_dir),sort_keys=True,indent=2))
