"""Source occurrence to physical S4/S5 crosswalk for the NO_GO coincident profile."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"factory"))
from osm_lab import derive, need, sha, canon, plan
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify


def bind(source, blob, receipt):
    need(receipt.get("release")=="NO_GO" and receipt.get("drivable") is False and
         receipt.get("profile")=="LAB_COINCIDENT_KEYS_GEOMETRY_ONLY","unsupported receipt profile")
    need(sha(source)==receipt["source"]["source_sha256"] and sha(blob)==receipt["artifact"]["sha256"],
         "source or MP0 pin mismatch")
    need(blob[13:86]==b"NO_GO"+bytes(68),"not detached laboratory MP0")
    xy,pairs,graph,summary=derive(source,lab_long_s4=True,lab_coincident_s0=True)
    need(sha(canon(graph))==receipt["source_graph_sha256"] and
         summary["retained_way_segment_node_ids"]==receipt["source"]["retained_way_segment_node_ids"],
         "source occurrence or graph pin mismatch")
    decoded=verify(blob,lab_long_s4=True,lab_coincident_s0=True)
    expected=plan(graph,strategy="min-cut",max_raw=receipt["partition_projected_budget"],
                  lab_long_s4=True,lab_coincident_s0=True)
    boxes={tuple(p["bbox"]):p["ordinal"] for p in decoded["parcels"]}
    need(len(boxes)==len(expected["parcels"]),"mismatch in parcel inventory")
    groups={}
    for parcel in expected["parcels"]:
        w,s,e,n=parcel["bbox_half_open"]
        ordinal=boxes[(w,s,e-1,n-1)]
        need(ordinal not in groups,"duplicate planned parcel")
        groups[ordinal]=sorted((xy[row["id"]],row["id"]) for row in parcel["nodes"])
    heads_by_coordinate=defaultdict(list)
    occurrence_by_heads={}
    source_to_head={}
    data={}
    for parcel in decoded["parcels"]:
        i=parcel["ordinal"]
        off,size=parcel["file_offset"],parcel["packed_size"]
        raw=zlib.decompress(blob[off:off+size])  # previously bounded by verify()
        g=read(raw)
        data[i]=g
        for (point,node),j in zip(groups[i],sorted(g["nodes"]),strict=True):
            need(g["coordinates"][j]==point and node not in source_to_head,"logical head/source order mismatch")
            source_to_head[node]=(i,j)
            heads_by_coordinate[point].append((i,j))
    # Recover original way direction. The writer's stored orientation is
    # source ID order, not necessarily the order of refs in the OSM way.
    ways={int(w.attrib["id"]):[int(n.attrib["ref"]) for n in w.findall("nd")]
          for w in ET.fromstring(source).findall("way")}
    for key,(a,b) in pairs.items():
        w,o=key
        src_a,src_b=ways[w][o:o+2]
        need(tuple(sorted((src_a,src_b)))==(a,b),"source direction mismatch")
        stored=source_to_head[a],source_to_head[b]
        need(stored not in occurrence_by_heads,"aliased logical edge")
        occurrence_by_heads[stored]=[w,o,src_a,src_b,src_a==a,[]]
    for i,g in data.items():
        for eid,e in enumerate(g["edges"]):
            leaves=[]
            for foreign,slot in e["ends"]:
                if not foreign:
                    need(slot in g["nodes"],"decoded continuation as head")
                    leaves.append((i,slot))
                else:
                    candidates=heads_by_coordinate[g["secondary"][slot]]
                    need(len(candidates)==1 and candidates[0][0]!=i,"ambiguous or local S2 head")
                    leaves.append(candidates[0])
            key=tuple(leaves)
            need(key in occurrence_by_heads,"unexpected S5 order or source edge")
            occurrence_by_heads[key][5].append([i,eid,*[[f,slot] for f,slot in e["ends"]]])
    records=[]
    for heads,row in occurrence_by_heads.items():
        copies=row[5]
        owners={p for p,_ in heads}
        need(len(copies)==len(owners) and {c[0] for c in copies}==owners,
             "missing/duplicated reciprocal S5 copy")
        records.append([*row[:5],*[list(h) for h in heads],sorted(copies)])
    records.sort()
    physical=sum(len(row[-1]) for row in records)
    need(len(records)==len(decoded["logical_keyed_edges"]) and
         physical==receipt["artifact"]["physical_s5_records"],"crosswalk does not cover MP0 ledger")
    return dict(schema="mp0-physical-crosswalk-v1",source_sha256=sha(source),mp0_sha256=sha(blob),
                logical_edges=len(records),source_heads=len(source_to_head),physical_s5=physical,
                reciprocal_pairs=physical-len(records),records_sha256=sha(canon(records)),
                release="NO_GO",address_inference=False),records


def cli():
    parser=argparse.ArgumentParser(description=__doc__)
    for k in ("source","mp0","receipt"):
        parser.add_argument(k,type=Path)
    parser.add_argument("--local-ledger",type=Path,help="optional private output, never publish")
    a=parser.parse_args()
    summary,rows=bind(a.source.read_bytes(),a.mp0.read_bytes(),json.loads(a.receipt.read_bytes()))
    if a.local_ledger is not None:
        with a.local_ledger.open("xb") as stream:
            stream.write(canon(dict(summary=summary,records=rows))+b"\n")
    print(json.dumps(summary,sort_keys=True,indent=2))


if __name__=="__main__":
    cli()
