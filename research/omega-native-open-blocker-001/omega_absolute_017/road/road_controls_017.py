"""Positive numeric controls on valid authored wire; host-only negatives."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import sys

import author_road_017 as author
import road_readback_017 as read

need=read.need
PARTS=("A","B","C")
POSITIVE={
    "WEST_EVEN":("FEED",0,100,[1715,0],1041),
    "WEST_ODD":("FEED",1,101,[1715,0],1041),
    "ORCHARD_EVEN":("B_SPUR",0,234,[2300,81],295),
    "THROUGH_EVEN":("C_THROUGH",0,324,[2900,10],365),
}


def refused(fn,want):
    try:
        fn()
    except ValueError as exc:
        need(want in str(exc),"wrong host-negative cut: "+str(exc))
        return str(exc)
    raise ValueError("negative incorrectly accepted: "+want)


def offline(source,layouts):
    a,b=(layouts[k] for k in ("A","B"))
    B=a["pages_in_order"]
    heads={r["node"]:r for r in a["heads"].values()}
    need(set(o["rd"] for o in heads["JOIN"]["arms"])=={0,1,2,3} and len(heads["JOIN"]["arms"])==6,
         "shared address/name domain no longer covers a true wide S4")
    need(heads["JOIN"]["typed_xyz"][:2]==heads["UPPER"]["typed_xyz"][:2] and
         heads["JOIN"]["typed_xyz"][2]!=heads["UPPER"]["typed_xyz"][2],
         "independent grade-separated S4 negative no longer distinct")
    actual={t["claim"]:(t["edge"],t["side"],t["number"],t["xy"],t["offset"]) for t in a["addresses"]}
    need(actual==POSITIVE,"survey witness drifted")
    def changed(part,pos,key,f):
        out=bytearray(B[part])
        struct.pack_into(f,out,pos,key)
        return {**B,part:bytes(out)}
    blue=next(o for o in a["owners"] if o["edge"]=="BLUE" and o["part"]=="B")
    pos=struct.unpack_from("<H",B["B"],28)[0]+7*blue["ordinal"]+3
    wrong_road=changed("B",pos,3,"<I")
    address=struct.unpack_from("<H",B["A"],32)[0]+9
    wrong_number=changed("A",address,102,"<H")
    need(read.read_page(wrong_number["A"]).s8!=read.read_page(B["A"]).s8,
         "shape-valid negative does not change an S8 singleton")
    # All byte-only negative checks are
    # bounded mutations of invented laboratory data, refused in the host reader.
    misplaced={**B,"B":b["pages_in_order"]["B"]}
    door=deepcopy(source)
    door["address_claims"][0]["doorway_xy"][1]*=-1
    absent=deepcopy(source)
    absent["address_claims"].pop()
    numeric=deepcopy(source)
    numeric["address_claims"][2]["number"]="234A"
    ambiguous=deepcopy(source)
    # B_LINK and RED_LINK deliberately share the same XY line. A B_LINK
    # approach selected just by XY would touch the physical RED_LINK at its end.
    next(n for n in ambiguous["nodes"] if n[0]=="BJ")[2]+=2
    ambiguous["address_claims"][2].update(edge="B_LINK",xy=[2426,0],doorway_xy=[2426,10])
    inherited=deepcopy(source)
    next(r for r in inherited["records"] if r["kind"]=="hold")["binding"]=["BJ",["B_LINK",1],["GREEN",0]]
    return dict(independent_positive={"six_arm_head_has_all_four_RDs":True,
                "same_xy_different_signed_S4":True,"travel_allowed_is_not_inferred":True,"fixture_survey_claims":len(actual)},
                negative_controls={
        "stale_same_geometry_S7_owner":refused(lambda:read.bind(wrong_road,source,"A"),"S7 road owner"),
        "shape_valid_wrong_S8_singleton":refused(lambda:read.bind(wrong_number,source,"A"),"S8 differs"),
        "mixed_binary_layout":refused(lambda:read.bind(misplaced,source,"A"),"mixed physical S5"),
        "contradicted_doorway_side":refused(lambda:read.claims(door),"approached storage side"),
        "unattested_S8_row":refused(lambda:read.bind(B,absent,"A"),"S8 differs"),
        "unsupported_address_suffix":refused(lambda:read.claims(numeric),"unproved exact address"),
        "same_XY_competing_approach":refused(lambda:read.claims(ambiguous),"competing doorway"),
        "held_via_way_not_projectable":refused(lambda:read.bind(B,inherited,"A"),"held policy")})


def load_stock_path(repo):
    base=author.load(repo,"road_controls_016")
    p=Path(repo)/base.ENTRY
    b=read.bounded(p,120_000)
    need(read.sha(b)==base.ENTRY_SHA,"frozen route numeric witness drift")
    s=spec_from_file_location("_omega017_pinned_014_route",p)
    helper=module_from_spec(s)
    sys.modules[s.name]=helper
    exec(compile(b,str(p),"exec"),vars(helper))
    succ=helper.exact_helper(repo,"omega_absolute_011/navigation/native_successor_011.py","_omega017_succ")
    typ=helper.exact_helper(repo,"omega_absolute_012/road/typed_incidence_012.py","_omega017_inc")
    return base,succ,typ


def native(repo,modules,source,layouts,legacy,s8):
    """Use actual adorned pages for two unmodified local component witnesses."""
    s8.helper(repo,"turn")
    addr=s8.helper(repo,"address")
    _,m=s8.helper(repo,"runtime").lab(repo,modules)
    F=m[2]
    base,succ,typ=load_stock_path(repo)
    # Route stock setup uses the same immutable component reproducibility oracle
    # as 014/016. No fabricated provider, guest context or final RouteCalculation.
    helper=sys.modules["_omega017_pinned_014_route"]
    rt=helper.helper_runtime(succ.load_turn(repo),succ,repo,modules)
    fixture_geometry=read.geometry_source(source)
    g=legacy.graph(fixture_geometry)
    result={}
    for key,layout in sorted(layouts.items()):
        positive=[]
        negative=[]
        collected={}
        for a in layout["addresses"]:
            part,p,rd,e,s,q=(a[k] for k in ("part","parcel","rd","ordinal","side","number"))
            raw=layout["pages"][p]
            if (p,rd) not in collected:
                # Retain real S7 names and full S4/S5 incidence; change only S8
                # for the comparator. It is independently decoded by OMEGA012.
                no_s8=s8.reframe(raw,b"")
                yes=s8.native_collect(m,raw,p,rd,addr)
                no=s8.native_collect(m,no_s8,p,rd,addr)
                need(set(yes[1])==set(no[1]),"S8 changed named S7 candidate keys")
                collected[p,rd]=yes,no
            (data,records,counts),(prior,old_records,before)=collected[p,rd]
            choice,match=addr.candidate_choice(m,data,records,q)
            need(choice is not None and choice[1:]==(a["s5_key"],s) and match["eligible_candidate_sides"]==1,
                 "native chosen key/side disagrees with exact S7/S8 source")
            cls,quant=addr.quantizer(m,data,records,choice,q,True)
            w,point,geom=addr.geometry(m,raw,e,cls)
            xy=list(F["points"](point)[0])
            need(xy==a["xy"] and geom["accumulated_offset_word"]==a["offset"] and cls==a["position_class"],
                 "stock interpolation differs from exact independently declared midpoint")
            need(w["length_word"]==2*a["offset"],"address not on exact stored S5 metric")
            old,old_receipt=addr.candidate_choice(m,prior,old_records,q)
            need(old is None and old_receipt["key_untouched"],"address selected without its S8 evidence")
            # This neighbouring number is never among the valid same-owner same-
            # parcel claims; derive separately to avoid opposite-side singleton.
            miss=q+3
            missing,miss_receipt=addr.candidate_choice(m,data,records,miss)
            need(missing is None and miss_receipt["key_untouched"],"nonexistent authored number wrote a key")
            positive.append(dict(claim=a["claim"],s5_key=a["s5_key"],rd=rd,side=s,number=q,
                            decoded_parcel_sha256=read.sha(raw),stock_position_class=cls,stock_xy=xy,
                            stock_offset_word=geom["accumulated_offset_word"],collector=counts,
                            stock_selection_steps=match["stock_steps"],stock_quantizer_steps=quant["stock_steps"],
                            shape_sha256=geom["geometry_sha256"]))
            negative.append(dict(claim=a["claim"],S8_removed_no_key=True,neighbor_number=miss,neighbor_no_key=True,
                                 unchanged_S7_candidate_count=len(old_records),no_s8_collector=before))
        legacy_pages,legacy_binding,legacy_decoded=author.geometry(legacy,g,key)
        need(legacy_pages==layout["legacy_projection"],"stock fixture projection drift")
        # Feed actual S7/S8-augmented raw pages to the prior stock numeric
        # consumer. Offline peer routine independently receives the legacy
        # projection only; it is still not a native provider.
        native_pages=base.projected(rt,g,succ,typ,layout["pages_in_order"],legacy_decoded)
        witness=base.exact_chain(rt,succ,native_pages,legacy_decoded,legacy_pages,legacy_binding,fixture_geometry)
        actual_by_key={o["s5_key"]:o for o in layout["owners"]}
        for item in witness["partial_candidates"]:
            o=actual_by_key[item["physical_s5"]]
            need(o["edge"]==item["edge"],"local route and exact S7 names bind a different physical edge")
            item["verified_S7_rd"]=o["rd"]
            item["verified_S7_street_id"]=o["street_id"]
        result[key]=dict(stock_address_positives=positive,stock_address_negatives=negative,
                         route_named_prefix=witness,provider_called=False)
    return dict(scope="unchanged local numeric address and route kernels on actual named authored parcel bytes",
                layouts=result,stock_exact_S8_hits=sum(len(v["stock_address_positives"]) for v in result.values()),
                stock_address_misses=sum(2*len(v["stock_address_negatives"]) for v in result.values()),
                stock_route_partial_candidates=sum(len(v["route_named_prefix"]["partial_candidates"]) for v in result.values()),
                stock_route_mechanism_keeps_external_sentinel=True,physical_navigation_confirmed=False,
                original_code_source_sha256=rt.n.stock_fingerprints)
