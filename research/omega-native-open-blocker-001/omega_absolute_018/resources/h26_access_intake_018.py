"""Conservative access-evidence intake; no S8/POI and no personal data output.

Counts direct driveway-to-address geometry in the pinned historical H26
source only. A structural candidate never means that approach, side, public
vehicle rights or current civic registry authority is established.
"""
import argparse
from collections import defaultdict
from hashlib import file_digest,sha256
import json
from pathlib import Path
import unicodedata
import xml.etree.ElementTree as ET
import zipfile

ARCHIVE="a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
SOURCE="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
CROSS="1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7"
FROZEN_MP0="d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"


def need(ok,why):
    if not ok:
        raise ValueError(why)


def norm(label):
    # Equality only: no abbreviations, transliteration, fuzzy names or geocoding.
    return " ".join(unicodedata.normalize("NFC",label).casefold().split())


def clear_vehicle_access(tags):
    """Narrow observed tag pattern, not generic legal inference from highway."""
    tiers=("motorcar","motor_vehicle","vehicle","access")
    affirm={"yes","designated"}
    # Reject contradictory/broad restrictive or conditional access, rather than
    # extending OSM precedence to a legal conclusion. OSM does not attest that
    # the restriction is current or that an address uses the driveway.
    return (any(tags.get(k) in affirm for k in tiers[:2])
        and all(tags.get(k,"yes") in affirm for k in tiers)
        and not any(k.startswith(("barrier","locked")) or "conditional" in k or
               (k.startswith("oneway") and tags[k] not in ("no","0","false"))
            for k in tags))


def qualifies(source,proof):
    """Check explicitly provided evidence without inference or binary emission.

    'source' is one exact typed edge binding: edition, segment, two directional
    endpoint identities and local in-lane position. 'proof' must be independent
    of the source edit. This test checks matching references, not trust in an
    assertion or permission to construct a new real address.
    """
    if any(k not in source for k in ("edition","segment","ends","number","number_parity","side","position")):
        return False
    keys=("edition","segment","ends","number","number_parity","side","position")
    if any(k not in proof or source[k]!=proof[k] for k in keys):
        return False
    def hash_string(s):
        return type(s) is str and len(s)==64 and all(x in "0123456789abcdef" for x in s)
    a,b=(proof.get(k) for k in ("civic_record_sha256","approach_record_sha256"))
    return (hash_string(source["edition"]) and hash_string(a) and hash_string(b) and a!=b
        and type(source["side"]) is int and source["side"] in (0,1)
        and type(source["position"]) is int and 0<source["position"]<8
        and type(source["number"]) is int and source["number"]>0
        and type(source["number_parity"]) is int and (source["number"]&1)==source["number_parity"]
        and type(source["ends"]) is tuple
        and len(source["ends"])==2 and source["ends"][0]!=source["ends"][1]
        and proof.get("independently_verified_current_civic_record") is True
        and proof.get("independently_verified_vehicle_approach") is True
        and proof.get("independently_verified_access") is True)


def source_scan(z,ways_wanted):
    names,addr,paths,blocked={},{},{},set()
    with z.open("DUAL-SOURCE.osm") as stream:
        events=ET.iterparse(stream,events=("start","end"))
        _,root=next(events)
        need(root.tag=="osm","pinned source XML shape")
        for ev,e in events:
            if ev!="end" or e.tag not in ("node","way","relation"):
                continue
            ident=int(e.attrib["id"])
            data=[(t.attrib["k"],t.attrib["v"]) for t in e.findall("tag")]
            tags=dict(data)
            if len(tags)!=len(data):
                raise ValueError("duplicate historical OSM tag")
            if e.tag=="node":
                if "barrier" in tags or tags.get("locked") in ("yes","true","1"):
                    blocked.add(ident)
                if tags.get("addr:housenumber") and tags.get("addr:street"):
                    addr[ident]=norm(tags["addr:street"])
            if e.tag=="way":
                if ident in ways_wanted and tags.get("name"):
                    names[ident]=norm(tags["name"])
                if tags.get("highway")=="service" and tags.get("service")=="driveway":
                    refs=tuple(int(x.attrib["ref"]) for x in e.findall("nd"))
                    if len(refs)>=2 and refs[0]!=refs[-1]:
                        paths[ident]=(refs,clear_vehicle_access(tags))
            root.remove(e)
    return names,addr,paths,blocked


def classify(addr,paths,blocked,incident):
    endpoint_matches = 0
    source_joins, express, unambiguous=defaultdict(set),defaultdict(set),set()
    for w,(nodes,explicit) in paths.items():
        for a,b in ((nodes[0],nodes[-1]),(nodes[-1],nodes[0])):
            if a in addr and a!=b:
                endpoint_matches += 1
                for road in incident.get(b,{}).get(addr[a],()):
                    source_joins[a].add((w,b,road))
                    if explicit and not blocked.intersection(nodes):
                        express[a].add((w,b,road))
    for a,choices in source_joins.items():
        if len(choices)==1 and choices==express.get(a):
            unambiguous.add(a)
    return dict(driveway_address_endpoint_pairs=endpoint_matches,named_crosswalk_join_addresses=len(source_joins),
                explicit_motor_access_pattern_addresses=len(express),
                one_structural_approach_candidate_addresses=len(unambiguous),
                independently_verified_real_approaches=0,authored_real_s8=0)


def report(archive):
    need(not archive.is_symlink() and archive.is_file(),"expected exact H26 archive")
    with archive.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ARCHIVE,"different H26 source archive")
    with zipfile.ZipFile(archive) as z:
        with z.open("DUAL-SOURCE.osm") as stream:
            need(file_digest(stream,"sha256").hexdigest()==SOURCE,"exact OSM lineage changed")
        raw=z.read("FINAL-CROSSWALK.private.json")
        need(sha256(raw).hexdigest()==CROSS,"exact ordinary map occurrence lineage changed")
        edge_source=json.loads(raw)
        need(edge_source["summary"]["source_sha256"]==SOURCE
             and edge_source["summary"]["logical_edges"]==len(edge_source["records"])==114653
             and edge_source["summary"]["address_inference"] is False, "unsupported source handoff")
        edges=edge_source["records"]
        names,addr,paths,blocked=source_scan(z,{r[0] for r in edges})
        join_nodes={n for nodes,_ in paths.values() for n in (nodes[0],nodes[-1])}
        incident=defaultdict(lambda:defaultdict(set))
        for way,_,a,b,*_ in edges:
            name=names.get(way)
            if name:
                for node in (a,b):
                    if node in join_nodes:
                        incident[node][name].add(way)
        counts=classify(addr,paths,blocked,incident)
    return dict(schema="omega018-h26-conservative-access-intake-v1",status="BLOCKER 001 / NO_GO",
                archive_sha256=ARCHIVE,source_sha256=SOURCE,source_crosswalk_sha256=CROSS,
                protected_mp0_revision=FROZEN_MP0,source_driveway_ways=len(paths),**counts,
                scope="historical OSM direct driveway linkage only; not present-day permissions or legal evidence",
                missing="independent current civic registry, exact motor approach, vehicle right, side and position",
                original_data_emitted=False,iso_created=False,accepted_gates=[])


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("archive",type=Path)
    a=ap.parse_args()
    try:
        print(json.dumps(report(a.archive),sort_keys=True,indent=2))
    except (ValueError,KeyError,OSError,zipfile.BadZipFile,ET.ParseError) as e:
        ap.exit(2,"H26 intake held: "+str(e)+"\n")
