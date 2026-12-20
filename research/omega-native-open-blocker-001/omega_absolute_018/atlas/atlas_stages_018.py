"""Bind actual FEA to one exact map revision, then independently read it back."""
from lab_build_018 import encode, parse, require, sha
from source_domains_018 import graphic_policy


def render(base16, road, names, graphics):
    from atlas_scene_017 import compile_scene
    from scene_read_017 import PROOF_NAME
    report,files=compile_scene(base16,road,names,label_policy=graphic_policy(graphics))
    return {**files,PROOF_NAME:encode(report)}


def verify(road,names,files):
    from scene_read_017 import (FEA_NAME, LINEAGE_NAME, PROOF_NAME, NO_GO, record,
                                read_fea, revision_ids, verify_lineage)
    r=parse(files[PROOF_NAME])
    lineage=parse(files[LINEAGE_NAME])
    ids=revision_ids(road,names)
    require(r["schema"]=="omega017-held-fea-v1" and r["release"]==NO_GO and
            r["installable"] is r["live_atlas"] is r["physical_frame"] is False and
            r["gates_promoted"]==[] and all(r[k]==lineage[k]==v for k,v in ids.items()),
            "mixed edition FEA or out-of-scope display proof")
    require({k:record(v) for k,v in files.items() if k!=PROOF_NAME}==r["files"] and
            lineage["fea_sha256"]==sha(files[FEA_NAME]),"FEA member and readback manifest split")
    fs,g=read_fea(files[FEA_NAME])
    require(g==lineage["grid"]==r["grid"] and lineage["label_policy"]==r["label_policy"],
            "FEA zoom descriptor/policy readback")
    k,l=verify_lineage(fs,lineage["features"],road["owners"],names["street_names"],r["label_policy"])
    require(k//3==r["source_logical_edges"] and l==r["type195_titles"],"FEA scope mismatch")
    return {"wire_sha256":sha(files[FEA_NAME]),"label_policy":r["label_policy"],
            "logical_features":k,"titles":l,"frames":r["frame_proofs"],
            "exact_revision":ids,"live_atlas":False},lineage

ROUTE_PLAN="ROUTE-DIFF-018.json"
OVERLAY="ROUTE-OVERLAY-018.json"


def overlay_witness(road,names,fea,guide,letter):
    from fractions import Fraction
    from scene_read_017 import FEA_NAME, read_fea
    checked,lineage=verify(road,names,fea)
    w=guide["layouts"][letter]
    require(w["disabled_edition_sha256"]==road["edition_sha256"] and
            w["profile_graph_revision_sha256"]==road["revision_sha256"] and
            w["container_sha256"]==road["container_sha256"],
            "route graphic belongs to a different typed MP0")
    options=[x for x in w["witnesses"] if x["edge_pieces"] and 2<=len(x["edge_pieces"])<=32]
    if not options:
        return feature_rows(fea),None,None
    def rank(q):
        pair=(q["source"]["claim"],q["target"]["claim"])
        return (pair!=("WEST_EVEN","THROUGH_EVEN"),pair)
    w=min(options,key=rank)
    records={(q["s5_key"],q["side"],q["number"]):q for q in road["addresses"]}
    endpoints=[]
    for k in ("source","target"):
        e=w[k]
        q=records.get((e["owner_s5"],e["s8_roadside"],e["number"]))
        require(q is not None and (q["claim"],q["edge"],q["rd"],q["offset"])==
                (e["claim"],e["edge"],e["rd"],e["stored_position"]),
                "route graphic attachment changed from attested S8")
        endpoints.append(q)
    owners={o["s5_key"]:o for o in road["owners"]}
    guide_features={q["edge"]:q["physical_s5_keys"] for q in lineage["features"] if q["wire"][3]==190}
    strokes=[]
    last=None
    units=0
    for row in w["edge_pieces"]:
        key=row["physical_s5"]
        item=owners[key]
        side=row["direction_side"]
        require(type(side) is int and side in (0,1),"route direction missing")
        a,b=(o["typed_xyz"] for o in item["ends"])
        ends=(a,b) if side==0 else (b,a)
        peer=row["reciprocal_physical_s5"]
        require(list(ends)==[row["typed_departure"],row["typed_arrival"]]
                and (last is None or last==ends[0]) and road["peers"].get(key)==peer and
                item["edge"]==row["logical_edge"] and item["rd"]==row["rd"] and
                key in guide_features[item["edge"]] and (peer is None or peer in guide_features[item["edge"]]),
                "graphic route no longer refers to connected typed S5/FEA")
        last=ends[1]
        lo,hi,total=row["first_offset"],row["last_offset"],item["metric"]
        require(type(lo) is type(hi) is int and 0<=min(lo,hi)<max(lo,hi)<=total and
                (hi>lo)==(side==0) and total==row["stored_full_edge_units"] and
                abs(hi-lo)==row["clipped_piece_units"],"invalid directed route clipping")
        units+=abs(hi-lo)
        strokes.append(tuple(tuple(round(Fraction(x*total+(y-x)*offset,total)) for x,y in zip(a[:2],b[:2]))
                             for offset in (lo,hi)))
    require(strokes[0][0]==tuple(endpoints[0]["xy"]) and strokes[-1][1]==tuple(endpoints[1]["xy"])
            and all(x[1]==y[0] for x,y in zip(strokes,strokes[1:])) and units==w["clipped_stored_metric_units"],
            "graphic route clipped length or endpoints disagree with S8")
    f=next(q for q in checked["frames"] if q["scale"]==200000 and q["turn_degrees"]==0)
    return read_fea(fea[FEA_NAME])[0],f,{
        "named_claims":[q["claim"] for q in endpoints],
        "attested_approaches":[[q["s5_key"],q["side"],q["number"],q["xy"]] for q in endpoints],
        "physical_s5_sequence":[r["physical_s5"] for r in w["edge_pieces"]],
        "logical_path":[r["logical_edge"] for r in w["edge_pieces"]],
        "clipped_stored_metric_units":units,"strokes":strokes,
    }


def feature_rows(fea):
    from scene_read_017 import FEA_NAME,read_fea
    return read_fea(fea[FEA_NAME])[0]


def diagnostic_overlay(pairs,raw_route):
    from compose_017 import compose
    route=parse(raw_route)
    pix={}
    result={}
    require(route["release"]=="BLOCKER 001 / NO_GO" and route["gates_promoted"]==[] and
            route["independent_algorithms_agree"] is True,"incorrect bounded route report")
    for layout,(road,names,fea) in sorted(pairs.items()):
        features,camera,guide=overlay_witness(road,names,fea,route,layout.upper())
        if guide is None:
            result[layout]=None
            continue
        png,v=compose(features,scale=200000,turn=0,center=tuple(camera["camera"]),
                      extent=camera["preview_extent"],route_strokes=guide["strokes"])
        require(v["road_pixels"]==camera["road_pixels"] and v["text_pixels"]==camera["text_pixels"]
                and v["route_pixels"]>0 and 1<=v["endpoint_marker_pixels"]<=10,
                "failed to draw route without changing base features")
        name=f"ROUTE-{layout.upper()}-200000.NON_DRIVABLE.png"
        pix[name]=png
        result[layout]={**guide,"image_sha256":sha(png),"image":name,"pixels":v["route_pixels"],
                        "endpoint_marker_pixels":v["endpoint_marker_pixels"]}
    require(len(pix) in (0,2) and (not pix or
            (len(set(pix.values()))==1 and result["a"]["strokes"]==result["b"]["strokes"])),
            "diagnostic frame changed under physical index permutation")
    return {**pix,OVERLAY:encode({"diagnostic_only":True,"live_atlas":False,"native_route":False,
                                 "route_receipt_sha256":sha(raw_route),"layouts":result})}


def read_overlay(pairs,raw_route,members):
    """Independent typed rejoin plus byte inventory; does not run a renderer."""
    guide=parse(raw_route)
    r=parse(members[OVERLAY])
    require(r["diagnostic_only"] is True and r["live_atlas"] is r["native_route"] is False and
            r["route_receipt_sha256"]==sha(raw_route),"stale route graphic provenance")
    expected={OVERLAY}
    rows={}
    for layout,(road,names,fea,d) in sorted(pairs.items()):
        _,_,want=overlay_witness(road,names,fea,guide,layout.upper())
        q=r["layouts"][layout]
        if want is None:
            require(q is None,"overlay invented an admissible route")
            rows[layout]=None
            continue
        require(encode({k:q[k] for k in want})==encode(want),"route graphic lineage changed")
        fn=f"ROUTE-{layout.upper()}-200000.NON_DRIVABLE.png"
        png=members[fn]
        expected.add(fn)
        require(q["image"]==fn and png.startswith(b"\x89PNG\r\n\x1a\n") and
                sha(png)==q["image_sha256"],"wrong route graphic bytes")
        records=[x for cat in d["pdx"]["categories"].values() for deck in cat[4:]
                 for _,items in deck for x in items]
        both=all(any(row[8]==key and row[2]==number and list(row[6:8])==xy for row in records)
                 for key,_,number,xy in q["attested_approaches"])
        rows[layout]={**q,"PDX_both_endpoint_witnesses":both}
    require(set(members)==expected and set(r["layouts"])==set(pairs),"wrong route graphic members")
    return rows
