"""Controlled selector edits on actual OMEGA018 MP0 A/B; not a POI inference rule.

A positive experiment changes an explicitly authored selector only in one
catalogue. The decoder must not let that fact propagate by equal title, XY,
road, or category to the other independent catalogue.
"""
import argparse
from copy import deepcopy
from pathlib import Path
import sys

from search_read_018 import legacy,need,sha
from unified_resources_018 import ROOT,compile_pack,verify


def rows_by_table(dec):
    res={}
    for category,content in dec["pdx"]["categories"].items():
        for kind,buckets in zip(("primary","secondary"),content[4:],strict=True):
            for (_,_,_),rows in buckets:
                for row in rows:
                    key=(category,kind,row[0])
                    need(key not in res,"not uniquely declared synthetic test context")
                    res[key]=row
    return res


def controls(base16,road):
    import author_pack_017 as a
    r=legacy()
    baseline,dec,index=compile_pack(base16,road)
    _,plan=a.fixture()
    old=rows_by_table(dec)
    library=a.helpers(base16)
    codec=library[3]
    need(len(old)==17 and index.receipt["physical_named_S7"]==18,"unexpected exact control footprint")
    both={k for k,v in old.items() if k[1]=="primary" and (k[0],"secondary",k[2]) in old}
    need(len(both)>2,"no overlapping exact titles in both independent catalogues")
    results={}
    for card,choice,new in (("primary","MID-LOW",(7,3)),("secondary","MID-UP",(6,2))):
        intent=deepcopy(plan)
        cat=intent["categories"][0]
        occurrence=next(x for x in cat[card] if x[0]==choice)
        expected_old=tuple(occurrence[2:])
        need(expected_old!=new,"mutation does not change an explicit selector")
        occurrence[2:]=new
        logical,_,sites=a.compile_pdx(dec,intent,dec["common_prefix"],library)
        updated={**baseline,"PDX":codec.pack_zip1(logical)}
        got,q=verify(road,updated)
        r.verify_intent(got,intent)
        try:
            r.verify_intent(got,plan)
        except ValueError:
            pass
        else:
            raise ValueError("unchanged attestation accepted one edited selector")
        rows=rows_by_table(got)
        target=(cat["code"],card,sites[choice]["title"])
        need(rows.keys()==old.keys() and target in rows,"edited catalogue membership changed")
        need([k for k in rows if rows[k]!=old[k]]==[target],"selector edit escaped its original catalogue record")
        v=rows[target]
        need(v[:9]==old[target][:9] and v[9:11]==new and old[target][9:11]==expected_old,
             "changed ownership or geometry instead of the declared selectors")
        diff=sum(x!=y for x,y in zip(dec["logical"]["PDX"],logical,strict=True))
        need(diff==2 and all(updated[k]==v for k,v in baseline.items() if k!="PDX")
             and q.receipt==index.receipt,"address/turn/road dependencies rebuilt unrelated bytes")
        other="secondary" if card=="primary" else "primary"
        results[card]=dict(previous_selector=list(expected_old),assigned_selector=list(new),
                          logical_byte_changes=diff,record_count=len(rows),
                          other_catalogue_rows=sum(k[1]==other for k in rows),
                          different_non_PDX_resources=[],pdx_candidate_sha256=sha(updated["PDX"]))
    titles={(key[2]):v for key,v in old.items() if key[:2]==(9170,"primary")}
    x,y=titles["MID LOWER TERRACE"],titles["MID UPPER TERRACE"]
    need(x[6:8]==y[6:8] and x[8]!=y[8] and x[9:11]!=y[9:11],
         "control does not disprove coordinate-only selector inference")
    return dict(edition_sha256=road["edition_sha256"],revision_sha256=road["revision_sha256"],
                same_xy_distinct_typed_S5_and_selector=True,
                both_catalogues_shared_titles=len(both),edits=results)


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    for p in ("base17","base16","road-A","road-B"):
        ap.add_argument("--"+p,required=True,type=Path)
    z=ap.parse_args()
    sys.path[:0]=[str(z.base17/ROOT/"omega_absolute_017/resources"),
                  str(Path(__file__).resolve().parents[1]/"road")]
    from mp0_container_018 import open_profile
    a,b=(controls(z.base16,open_profile(p,base17=z.base17)) for p in (z.road_A,z.road_B))
    sys.stdout.buffer.write(legacy().encode(dict(schema="omega018-pdx-catalogue-edit-control-v1",
        status="BLOCKER 001 / NO_GO",cases={"A":a,"B":b},
        scope="explicit synthetic selector clause only; no undiscovered/native selector model",
        iso_created=False,real_poi_selector_inferred=False,accepted_gates=[])))
