"""Replay source, target and denial controls against exact OMEGA 021, no media writes."""
from pathlib import Path
from copy import deepcopy
from hashlib import sha256
import argparse
import json
import sys
from address_source_022 import assess_snapshot,assess_packet,canon,hx,need,ROLES,HOLD

TREE=Path("research/omega-native-open-blocker-001")
FROZEN="0d7d9257dcc30aa00804a17d05b9c884ec55e854"
KOS="449d190e21106bb4521faeee3c21f88fb68e0dd0edbe88738e405d54c8d2b656"
H26="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
RES="f9b505383e9d79756fc739897b2d92da0da1581e3eefc03dd36096df99e5ed1d"

def resources(base,base20,base16):
    t=base/TREE
    sys.path[:0]=[str(t/"omega_absolute_021/road"),str(t/"omega_absolute_021/resources")]
    import scale_021 as scale, resource_factory_021 as factory
    from named_wire_021 import named_index
    factory.configure(base20)
    facts={}; examples={}
    for layout in ("A","B"):
        blob,bind,_=scale.build(base20,12,layout)
        def reopen(b,bind=bind):
            road=scale.read(base20,b,bind,expected_edition=bind["edition_sha256"])
            # named_index also verifies that S9/S10 are both empty in this supported dialect.
            idx=named_index(road)
            return [dict(key=k,street=e["street_id"],xyz=[x["typed_xyz"] for x in e["ends"]],
                         typed_nodes=[x["node"] for x in e["ends"]],metric_space="LAB-GRID-XY",straight=True)
                    for k,e in idx["edges"].items() if not any(x["foreign"] for x in e["ends"])]
        road=scale.read(base20,blob,bind)
        claim=next(c for c in road["addresses"] if c["claim"]=="START_DOOR")
        edge=next(e for e in reopen(blob) if e["key"]==claim["s5_key"])
        level=edge["xyz"][0][2]; need(level==edge["xyz"][1][2],"fixture elevation not constant")
        claimxy=[*claim["xy"],level]; appxy=[*claim["doorway_xy"],level]
        f,t1=edge["xyz"]
        orient=(t1[0]-f[0])*(appxy[1]-claimxy[1])-(t1[1]-f[1])*(appxy[0]-claimxy[0])
        layers={
          "civic":dict(locality="LAB",street=edge["street"],house=str(claim["number"]),building="LAB-020"),
          "permission":dict(building="LAB-020",approach="LAB-ACCESS",vehicle="motorcar",unconditional=True,public=True,contested=False),
          "survey":dict(building="LAB-020",approach="LAB-ACCESS",street=edge["street"],edition_sha256=hx(blob),
                        edge_key=edge["key"],typed_nodes=edge["typed_nodes"],access_xy_z=appxy,road_contact_xy_z=claimxy,
                        metric_space=edge["metric_space"],side="LEFT" if orient>0 else "RIGHT",position=[1,2])}
        def encode(vals):
            docs={};pins={}
            for k,v in vals.items():
                auth="LAB-"+k;rid=k+"-record"
                docs[k]=canon({"role":k,"authority":auth,"record_id":rid,"from":"2025-01-01","through":"2026-12-31","evidence":v})
                pins[k]=dict(authority=auth,record_id=rid,sha256=hx(docs[k]))
            return docs,pins
        def eval_(vals,*,target=blob,reader=reopen,stamp="2026-12-21"):
            docs,pins=encode(vals)
            return assess_packet(docs,pins=pins,as_of=stamp,mp0_bytes=target,edition_sha256=hx(target),read_edges=reader)
        pos=eval_(layers)
        need(pos["source_candidate"] and not pos["wire_ready"] and pos["real_s8_emitted"]==0 and pos["parity"]=="EVEN","synthetic midpoint source join failed")
        checks={}
        for name,k,field,value in [
          ("pedestrian_only","permission","vehicle","pedestrian"),
          ("restricted_driveway","permission","public",False),("conditional","permission","unconditional",False),
          ("disputed","permission","contested",True),("wrong_building","permission","building","LAB-99"),
          ("other_driveway","permission","approach","LAB-NEXT"),("stale_edition","survey","edition_sha256","0"*64),
          ("reverse_typed_ends","survey","typed_nodes",edge["typed_nodes"][::-1]),("wrong_road","survey","street","NOT_SAME"),
          ("wrong_level_same_XY","survey","road_contact_xy_z",[*claimxy[:2],level+1]),("off_edge","survey","road_contact_xy_z",appxy),
          ("wrong_side","survey","side","RIGHT" if orient>0 else "LEFT"),("wrong_fraction","survey","position",[1,3]),
          ("collinear_or_centerline_approach","survey","access_xy_z",claimxy),("other_grid","survey","metric_space","DIFFERENT")]:
            vals=deepcopy(layers); vals[k][field]=value
            result=eval_(vals)
            need(not result["source_candidate"],"negative accepted: "+name);checks[name]=result["reason"]
        for name,wrong in [("missing_civic",{k:v for k,v in layers.items() if k!="civic"}),
                           ("building_only",{"civic":layers["civic"]})]:
            result=eval_(wrong);need(not result["source_candidate"],name);checks[name]=result["reason"]
        result=eval_(layers,stamp="2027-01-01");need(not result["source_candidate"],"expired accepted");checks["expired"]=result["reason"]
        docs,pins=encode(layers); docs["survey"]+=b" "
        result=assess_packet(docs,pins=pins,as_of="2026-12-21",mp0_bytes=blob,edition_sha256=hx(blob),read_edges=reopen)
        need(not result["source_candidate"],"unapproved source edit accepted");checks["changed_source_bytes"]=result["reason"]
        result=eval_(layers,reader=lambda b:reopen(b)*2);need(not result["source_candidate"],"duplicate accepted");checks["duplicate_physical_anchor"]=result["reason"]
        vals=deepcopy(layers); vals["civic"]["house"]="20A"; suffix=eval_(vals)
        need(suffix["source_candidate"] and suffix["suffix_present"] and not suffix["wire_ready"],"lost suffix")
        spec=factory.terrace_spec(road,12)
        wires,receipt=factory.compile_profile_resources(base16,road,spec)
        _,wirecheck=factory.verify_profile_resources(road,spec,wires)
        need(receipt==wirecheck and set(wires)==set("RD CTY CT CL RT RL PDX IOF IL TYP".split()),"resource re-open mismatch")
        facts[layout]=dict(container_sha256=hx(blob),manifest_edition_sha256=bind["edition_sha256"],s5_key=edge["key"],
             point={"side":pos["side"],"position":pos["position"],"parity":pos["parity"],"wire_ready":False},
             synthetic_approval_only=True,denials=checks,resource_sha256={k:hx(b) for k,b in sorted(wires.items())},
             preserved_suffix_not_encoded=suffix["suffix_present"])
        examples[layout]=(blob,layers,reopen,encode,wires,road,spec)
    need(facts["A"]["s5_key"]!=facts["B"]["s5_key"] and facts["A"]["point"]==facts["B"]["point"],"cross-edition controls not discriminating")
    blobA,vals,_,encode,wa,_,_=examples["A"];blobB,_,reader,_,wb,rb,sb=examples["B"]
    docs,pins=encode(vals)
    wrong=assess_packet(docs,pins=pins,as_of="2026-12-21",mp0_bytes=blobB,edition_sha256=hx(blobB),read_edges=reader)
    need(not wrong["source_candidate"],"accepted stale A claim in B")
    wrong_resources=[]
    for role in sorted(wb):
        altered=dict(wb);altered[role]=wa[role]
        try:factory.verify_profile_resources(rb,sb,altered)
        except ValueError:wrong_resources.append(role)
    need(set(wrong_resources)==set(wb),"mixed resources accepted")
    return dict(layouts=facts,stale_survey_different_actual_layout_refused=True,mixed_physical_resources_refused=wrong_resources)

def replay(base,base20,base16):
    scope=base/TREE
    def raw(p):return (scope/p).read_bytes()
    src=raw("map_factory_002/Kharkiv-Kosmichna-MF002.osm")
    past=raw("omega_absolute_021/resources/RESOURCE-FACTORY-021.RECEIPT.json")
    need(hx(past)==RES,"different historical resource receipt")
    hist=json.loads(past);z=hist["original_ordinary_zone"];bg=hist["profiles"]["BRIDGES"]["layouts"]["A"]["corner_coverage"]
    ade=raw("omega_absolute_011/resources/AUTHOR-ADDRESS-INDEX-011.json")
    ad=json.loads(ade);dc=ad["dispositions_and_compilation"]
    need(ad["input_sha256"]["source_xml"]==H26 and dc["unique_exact_address_labels"]==7504 and dc["mapped_with_same_named_road_incidence"]==1,"historical H26 pin mismatch")
    need(z["physical_matches"]==len(z["file_selector_roles"])==10 and z["physical_issued"] is False and z["author_zone_emitted"] is False and
         z["live_file_absence_tested"] is False and hist["historical_zone_dependency"]["abc_separate_lookup_role"] is True,
         "wrong ordinary resource context")
    roles={k:("V12_LAB_FEA_SEPARATE" if k=="FEA" else "HELD_NO_AUTHOR_GENERATOR" if k=="ZONE.CFG" else
              "EXACT_CONTROL_MP0_READBACK" if k=="MP0" else "REBUILT_TERRACE12_A_B") for k in ROLES}
    return dict(schema="omega022-address-and-resources-replay-v1",status=HOLD,
        source=assess_snapshot(src,expected_sha256=KOS),historical_h26=dict(sha256=hx(ade),exact_keys=dc["unique_exact_address_labels"],
            mapped_claims=dc["mapped"],duplicate_label_groups=dc["duplicate_exact_address_label_groups"],same_named_incidence=dc["mapped_with_same_named_road_incidence"],
            historical_only=True,car_access_proven=False),physical_control=resources(base,base20,base16),role_status=roles,TYP="REBUILT_TERRACE12_A_B",
        pinned_zone_observation=dict(source_receipt_sha256=RES,ordinary_roles=z["file_selector_roles"],pinned_original_ordinary_matches=z["physical_matches"],
            cold_names_missing=z["short_post_read_cold_would_select_unavailable_names"],abc_separate=True,
            absence_proven=False,author_created=False),bridges_held_owners=bg["owners_held"],native_acceptance=False,real_s8_emitted=0,iso_created=False)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for f in ("base","base20","base16"):p.add_argument(f,type=Path)
    a=p.parse_args();print(canon(replay(a.base,a.base20,a.base16)).decode(),end="")
