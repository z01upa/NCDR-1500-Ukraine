"""Source-only policy ledger; never projects permission onto an OEM key."""
import argparse,collections,hashlib,json,sqlite3
from pathlib import Path
from osm_index_023 import canon

KEYS=set("oneway barrier access motor_vehicle motorcar vehicle maxheight maxweight maxwidth maxlength maxspeed tunnel bridge layer conditional".split())
BASIC=set("no_left_turn no_right_turn no_straight_on only_left_turn only_right_turn only_straight_on".split())
def access(tags):
    """Most-specific explicit *unqualified* motorcar source claim. Not a right to drive."""
    for k in ("motorcar","motor_vehicle","vehicle","access"):
        if k in tags:
            v=tags[k]
            return k,("EXPLICIT_ALLOW" if v in ("yes","designated") else
                      "EXPLICIT_DENY" if v=="no" else "RESTRICTED_OR_UNRESOLVED")
    return None,"UNKNOWN_NO_DEFAULT_PROFILE"

def way_policy(t):
    k,claim=access(t); blockers=set()
    scoped=[key for key in t if ":" in key and key.split(":")[0] in ("oneway","access","vehicle","motor_vehicle","motorcar")]
    if scoped: blockers.add("SCOPED_ACCESS_OR_DIRECTION")
    if any("conditional" in key.split(":") for key in t): blockers.add("CONDITIONAL")
    if any(key.split(":")[0] in ("maxheight","maxwidth","maxweight","maxaxleload","maxlength","maxweightrating") for key in t): blockers.add("VEHICLE_PARAMETERS")
    if "barrier" in t and t["barrier"]!="no": blockers.add("BARRIER")
    if "junction" in t or t.get("highway")=="motorway": blockers.add("CHECK_IMPLIED_DIRECTION")
    if any(x in t for x in ("layer","level","bridge","tunnel")): blockers.add("RETAIN_GRADE_TYPED_IDS")
    if t.get("area")=="yes" or t.get("highway") in ("proposed","construction"): blockers.add("NOT_ORDINARY_TRAVERSABLE_LINE")
    d={"1":"FORWARD","true":"FORWARD","yes":"FORWARD","-1":"REVERSE",
       "no":"BOTH","false":"BOTH","0":"BOTH"}.get(t.get("oneway"),"UNRESOLVED" if "oneway" in t else "NOT_DECLARED")
    return dict(source_access_key=k,source_access_claim=claim,source_direction=d,unresolved=sorted(blockers),
                permission="WITHHELD")

def restriction(t,rs):
    groups=collections.defaultdict(list)
    for kind,i,role in rs: groups[role].append((kind,i))
    seq=[(k,r) for k,i,r in rs]; ideal=[("way","from"),("node","via"),("way","to")]
    simple=collections.Counter(seq)==collections.Counter(ideal)
    shape=("POINT" if seq==ideal else "POINT_DECLARED_ROLES_DIFFERENT_ORDER") if simple else (
        "ORDERED_VIA_WAY" if any(k=="way" for k,i in groups["via"]) else "OTHER_MEMBER_SHAPE")
    reasons=[]
    if set(t)!={"type","restriction"} or t.get("type")!="restriction": reasons.append("OTHER_OR_ADDITIONAL_TAGS")
    if t.get("restriction") not in BASIC: reasons.append("VALUE_OUTSIDE_SIX_BASIC_POINT_KINDS")
    if simple and groups["from"]==groups["to"]:reasons.append("SAME_FROM_TO_WAY")
    if not simple:reasons.append("REQUIRES_ORDERED_HISTORY" if shape=="ORDERED_VIA_WAY" else "UNSUPPORTED_ARITY_OR_MEMBER_KIND")
    return shape,sorted(reasons)

def audit(db):
    cx=sqlite3.connect(Path(db).resolve().as_uri()+"?mode=ro",uri=True)
    try:
        cx.execute("PRAGMA temp_store=FILE");cx.execute("PRAGMA cache_size=-16384")
        cx.execute("CREATE TEMP TABLE highway_nodes(id INTEGER PRIMARY KEY) WITHOUT ROWID")
        cx.execute("""INSERT OR IGNORE INTO highway_nodes SELECT r.target_id FROM objects o CROSS JOIN refs r
        ON r.owner_kind='way' AND r.owner_id=o.id WHERE o.kind='way' AND json_type(o.tags,'$.highway') IS NOT NULL""")
        sc=collections.Counter();flags=collections.Counter();claims=collections.Counter();directions=collections.Counter()
        holds=collections.Counter();shapes=collections.Counter();point=collections.Counter();batch=hashlib.sha256();old=hashlib.sha256()
        extra=0;witnesses={};nref=0
        for k in ("node","way","relation"):
            rows=cx.execute("""SELECT kind,o.id,version,stamp,tags,EXISTS(SELECT 1 FROM highway_nodes n WHERE n.id=o.id)
             FROM objects o WHERE kind=? AND tags!='{}' ORDER BY o.id""",(k,))
            for _,i,ver,stamp,j,incident in rows:
                t=json.loads(j);parts={a for key in t for a in key.split(":")}
                if k=="way" and "highway" in t: scope="highway_way"
                elif k=="node" and incident: scope="tagged_incident_node"
                elif k=="relation" and (t.get("type","").startswith("restriction") or "restriction" in parts): scope="restriction_relation"
                elif parts&KEYS:scope="other_explicit_transport_feature"
                else:continue
                sc[scope]+=1;flags.update(parts&KEYS)
                rs=list(cx.execute("SELECT target_kind,target_id,role FROM refs WHERE owner_kind=? AND owner_id=? ORDER BY ordinal",(k,i)))
                row=dict(typed_key=f"{k}/{i}",version=None if ver is None else str(ver),timestamp=stamp,capture=scope,tags=t,
                    ordered_nodes=[r[1] for r in rs] if k=="way" else [],ordered_members=rs if k=="relation" else [],
                    disposition="RETAIN_SOURCE_WITHHOLD_NATIVE_PERMISSION")
                old.update((canon(row)+"\n").encode())
                if scope=="restriction_relation":
                    shape,codes=restriction(t,rs);shapes[shape]+=1
                    if not codes and shape.startswith("POINT"):
                        point[t["restriction"]]+=1
                        if shape!="POINT":extra+=1
                    holds.update(codes)
                    record=[k,i,shape,codes,rs]
                elif scope=="highway_way":
                    policy=way_policy(t);claims[policy["source_access_claim"]]+=1;directions[policy["source_direction"]]+=1
                    holds.update(policy["unresolved"]);record=[k,i,policy]
                else:record=[k,i,sorted(parts&KEYS)]
                batch.update((canon(record)+"\n").encode())
        return dict(records_by_scope=dict(sc),record_count=sum(sc.values()),private_ledger_sha256=old.hexdigest(),
            typed_tags_present_on_records=dict(flags),source_policy_sha256=batch.hexdigest(),source_motorcar_claims=dict(claims),
            source_directions=dict(directions),overlapping_holds=dict(holds),relation_shapes=dict(shapes),
            simple_points_by_value_before_topology_or_encoding=dict(point),additional_basic_point_records_by_declared_role_not_wire_order=extra,
            real_permissions=0,real_mp0_emitted=False,road_test=False)
    finally:cx.close()
if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("db",type=Path);a=ap.parse_args()
    print(json.dumps(audit(a.db),indent=2,sort_keys=True))

