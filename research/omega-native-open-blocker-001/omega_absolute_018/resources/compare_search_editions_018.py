"""Reopen actual A and B packs; compare normalized semantics, not raw ordinals."""
import argparse
from pathlib import Path
import sys

from search_read_018 import legacy,need,sha
from unified_resources_018 import FILENAMES,ROOT,verify,proof


def open_pack(road,p):
    r=legacy()
    need(p.is_dir() and not p.is_symlink() and p.name.endswith(".NON_DRIVABLE"),
         "explicit fresh-format .NON_DRIVABLE pack required")
    paths=set(FILENAMES.values())|{"RESOURCE-PACK-018.json"}
    need({x.name for x in p.iterdir()}==paths, "wrong exact pack inventory")
    wires={role:r.bounded(p/name) for role,name in FILENAMES.items()}
    dec,idx=verify(road,wires)
    import author_pack_017 as author
    intent,_=author.fixture()
    r.verify_intent(dec,r.parse(intent))
    receipt=r.bounded(p/"RESOURCE-PACK-018.json")
    need(receipt==r.encode(proof(road,wires,dec,idx)),"resource pack manifest disagrees with held physical bytes")
    return wires,dec,idx,sha(receipt)


def canonical_semantics(dec,index):
    physical=dec["edges"]
    logical=lambda k: (physical[k]["part"],physical[k]["edge"],
                    [a["node"] for a in physical[k]["ends"]],
                    [a["typed_xyz"] for a in physical[k]["ends"]])
    poi=[]
    for code,(title,mode,count,grid,pri,sec) in dec["pdx"]["categories"].items():
        rows=[]
        for table in (pri,sec):
            rows.append([(b[0],[(r[:8],logical(r[8]),r[9:11]) for r in s]) for b,s in table])
        poi.append((code,title,mode,count,grid,rows))
    corners=[]
    for owner,links in dec["corners"].items():
        corners.append((owner,[(dest,dec["heads"][k]["node"],dec["heads"][k]["xyz"],text.decode("ascii"))
                              for dest,k,text in links]))
    addresses=sorted((logical(k),side,num,v["rd"],v["xy"],v["position_class"])
                     for (k,side,num),v in dec["s8"].items())
    return dict(cities=dec["cities"],search_cities=[x.decode("ascii") for x in index.city_labels],
                labels=dec["street_names"],search=get_search(index),poi=poi,corners=corners,addresses=addresses)


def get_search(index):
    return [(index.source.city_of_rd[i],n.decode("ascii"),source_keys) for i,(n,source_keys)
            in enumerate(zip(index.source.names,index.source.source_keys_by_rd,strict=True))]


def compare(road_A,pA,road_B,pB):
    r=legacy()
    a,ar,aq,ash=open_pack(road_A,pA); b,br,bq,bsh=open_pack(road_B,pB)
    need(aq.edition_sha256!=bq.edition_sha256 and aq.revision_sha256!=bq.revision_sha256,
         "distinct exact physical graph revisions required")
    want=canonical_semantics(ar,aq)
    need(want==canonical_semantics(br,bq),"logical address/search behavior changed after layout")
    ordinals_A={(v["part"],v["edge"]):k for k,v in ar["edges"].items()}
    ordinals_B={(v["part"],v["edge"]):k for k,v in br["edges"].items()}
    need(set(ordinals_A)==set(ordinals_B),"unmatched physical scene role")
    shifted=sum(ordinals_A[k]!=ordinals_B[k] for k in ordinals_A)
    need(shifted>0,"no physical address remap exercised")
    refused=[]
    for own,other,road,tag in ((a,b,road_A,"A"),(b,a,road_B,"B")):
        for role in sorted(own):
            try:
                verify(road,{**own,role:other[role]})
            except ValueError as e:
                need("edition" in str(e),"unexpected independence check boundary")
                refused.append(tag+":"+role)
            else:
                raise ValueError("actual foreign physical role accepted")
    return dict(schema="omega018-resource-profile-compare-v1",status="BLOCKER 001 / NO_GO",
                edition_A_sha256=aq.edition_sha256,edition_B_sha256=bq.edition_sha256,
                resource_pack_A_sha256=ash,resource_pack_B_sha256=bsh,
                ordinary_semantics_sha256=sha(r.encode(want)),physical_S5_remapped=shifted,
                physical_S5_total=len(ordinals_A),foreign_single_role_rejected=refused,
                search_labels_same=len(aq.source.names),pdx_primary_secondary=ar["pdx"]["rows"],
                directed_IL_same=sum(map(len,ar["corners"].values())),
                role_files_different=sorted(k for k in a if a[k]!=b[k]),
                live_provider=False,iso_created=False,accepted_gates=[])


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    for p in ("base17","road-A","road-B","pack-A","pack-B"):
        ap.add_argument("--"+p,required=True,type=Path)
    z=ap.parse_args()
    sys.path[:0]=[str(z.base17/ROOT/"omega_absolute_017/resources"),
                  str(Path(__file__).resolve().parents[1]/"road")]
    from mp0_container_018 import open_profile
    sys.stdout.buffer.write(legacy().encode(compare(open_profile(z.road_A,base17=z.base17),z.pack_A,
                                     open_profile(z.road_B,base17=z.base17),z.pack_B)))
