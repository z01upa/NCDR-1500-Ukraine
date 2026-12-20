"""Read-only H26 turn ledger; preserves source member order and never writes MP0."""
import argparse, collections, hashlib, json, sys, zipfile
from pathlib import Path
from osm_source_022 import ROOT, STATUS, basepath, canonical, need, sha
POINT={"no_left_turn","no_right_turn","no_straight_on","only_left_turn","only_right_turn","only_straight_on"}
def relation(tags,members):
    roles=[(k,role) for k,i,role in members]
    groups=collections.defaultdict(list)
    for k,i,role in members:groups[role].append((k,i))
    codes=[]
    if set(tags)!={"type","restriction"} or tags.get("type")!="restriction":
        codes.append("OTHER_OR_ADDITIONAL_TAGS")
    if tags.get("restriction") not in POINT:codes.append("VALUE_OUTSIDE_SIX_BASIC_POINT_KINDS")
    point_roles=collections.Counter({("way","from"):1,("node","via"):1,("way","to"):1})
    if collections.Counter(roles)==point_roles:
        kind="POINT" if roles==[("way","from"),("node","via"),("way","to")] else "POINT_DECLARED_ROLES_DIFFERENT_ORDER"
    elif ("way","via") in roles:
        kind="ORDERED_VIA_WAY"
        codes.append("REQUIRES_ORDERED_HISTORY")
    else:kind="OTHER_MEMBER_SHAPE";codes.append("UNSUPPORTED_ARITY_OR_MEMBER_KIND")
    # Roles may be recognized for audit without rewriting original ordered members.
    if kind.startswith("POINT") and groups["from"]==groups["to"]:codes.append("SAME_FROM_TO_WAY")
    return kind,sorted(codes)
def compile_registry(base,archive,output=None):
    base=basepath(base)
    import h26_points_021 as h
    with Path(archive).open("rb") as f:need(hashlib.file_digest(f,"sha256").hexdigest()==h.ZIP,"not strict H26 inputs")
    ledger=hashlib.sha256();count=collections.Counter();extra=collections.Counter();total=0;old_other_to_new=0
    with zipfile.ZipFile(archive) as z:
        with z.open("DUAL-SOURCE.osm") as f:need(hashlib.file_digest(f,"sha256").hexdigest()==h.OSM,"H26 source changed")
        def visit(e):
            nonlocal total,old_other_to_new
            if e.tag!="relation":return
            tags={q.get("k"):q.get("v") for q in e.findall("tag")}
            if not tags.get("type","").startswith("restriction") and not any(k.startswith("restriction") for k in tags):return
            ms=[(q.get("type"),int(q.get("ref")),q.get("role")) for q in e.findall("member")]
            kind,codes=relation(tags,ms);count[kind]+=1
            if kind=="POINT_DECLARED_ROLES_DIFFERENT_ORDER" and not codes:old_other_to_new+=1
            extra.update(codes)
            record=dict(source_sha256=h.OSM,key=f"relation/{e.get('id')}",version=e.get("version"),timestamp=e.get("timestamp"),
                        members=ms,tags=tags,shape=kind,extra_holds=codes,policy="HELD_NO_PROVED_NATIVE_RULE")
            enc=canonical(record);ledger.update(enc);total+=1
            if output is not None:output.write(enc)
        h.stream(z,visit)
    # Run the unchanged independent physical reader on the identical private input and immutable MP0.
    check=h.audit(base,archive)
    expected=json.loads((base/ROOT/"H26-POINTS-021.json").read_bytes())
    need(expected==check and sum(check["restriction_relation_inventory"].values())==total,"H26 independent baseline changed")
    return dict(schema="omega022-held-h26-source-turn-policy",status=STATUS,
        strict_archive_sha256=h.ZIP,exact_osm_sha256=h.OSM,physical_mp0_sha256=check["metric_mp0_sha256"],
        scope="Complete turn-restriction relation ledger of pinned DUAL-SOURCE; not complete real-world rules.",
        ledger_records=total,ledger_stream_sha256=ledger.hexdigest(),relation_shapes=dict(sorted(count.items())),
        additional_hold_reasons_overlap=dict(sorted(extra.items())),
        additional_basic_point_records_by_declared_role_not_wire_order=old_other_to_new,
        unchanged_021_physical_check=True,physical_witness_sha256=check["ordered_incidence_witness_sha256"],
        witnessed_pairs=check["point_pairs_with_distinct_physical_S5_on_same_S4"],physical_S5_copies=check["unique_physical_S5_examined"],
        selected_mask_bytes=check["raw_stored_selected_endpoint_masks"],via_topology=check["via_way_origin_chain_counts"],
        released_permissions=0,real_semantic_mp0_written=False)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("base21");p.add_argument("archive")
    p.add_argument("--private-ledger",type=Path,help="optional new private .jsonl; existing file is never overwritten")
    a=p.parse_args()
    if a.private_ledger:
        # Keep public report separate from user-supplied private output. Never overwrite an existing file.
        import tempfile,os
        need(not a.private_ledger.exists(),"private ledger already exists")
        with tempfile.NamedTemporaryFile(dir=a.private_ledger.parent) as f:
            receipt=compile_registry(a.base21,a.archive,f);f.flush()
            os.link(f.name,a.private_ledger)
    else:receipt=compile_registry(a.base21,a.archive)
    print(json.dumps(receipt,sort_keys=True,indent=2))
