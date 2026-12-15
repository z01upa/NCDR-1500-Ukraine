"""Synthetic projection-preserving route-boundary contract; not a Siemens ABI."""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from fractions import Fraction as Q
import hashlib
import json
from pathlib import Path
import re
import sys

STABLE_MAP=hashlib.sha256(b"ARMAGEDDON artificial geometry, not an MP0").hexdigest()
MAP_OTHER=hashlib.sha256(b"wrong synthetic fixture").hexdigest()
FOOTPRINT="NON_DRIVABLE_SYNTHETIC_ORACLE_ONLY"
ARCHIVE_SHA="32809c3bf34489c715b2d5ea799943de389d9cfa7cb8a356aed5b72723170c28"
SIDE_DOC="boundary neighbor stored vertex: start exits to this vertex, target approaches from this vertex; not native ABI/traffic-side bits"
class Reject(ValueError): pass

def require(ok, code):
    if not ok:
        raise Reject(code)

@dataclass(frozen=True)
class Road:
    key:int
    a:tuple[int,int]
    b:tuple[int,int]
    mm:int
    a_node:int
    b_node:int
    forward:bool=True
    backward:bool=True

    def point(self,t:Q):
        return tuple(Q(a)+t*(b-a) for a,b in zip(self.a,self.b))

    def permits(self,sign):
        return (sign==1 and self.forward) or (sign==-1 and self.backward)

@dataclass(frozen=True)
class Position:
    map_sha256:str
    namespace:str
    key:int
    role:str
    xy:tuple[Q,Q]
    offset:Q
    tag:int

@dataclass(frozen=True)
class Leg:
    key:int
    from_offset:Q
    to_offset:Q

    @property
    def sign(self):
        return 1 if self.to_offset>self.from_offset else -1

@dataclass(frozen=True)
class Result:
    legs:tuple[Leg,...]
    start_side:int
    goal_side:int
    length_mm:Q


def dot(a,b):
    return sum(x*y for x,y in zip(a,b))

def geometry(road, sample):
    """Exact synthetic projection arithmetic with separate lateral cross sign."""
    vec=tuple(b-a for a,b in zip(road.a,road.b))
    d=tuple(Q(p)-a for p,a in zip(sample,road.a))
    den=dot(vec,vec)
    require(den>0,"DEGENERATE_EDGE")
    t=dot(d,vec)/den
    cross=vec[0]*d[1]-vec[1]*d[0]
    return t,road.point(t),(cross>0)-(cross<0)


def check_position(p, road):
    require(p.namespace=="S5_EDGE", "WRONG_NAMESPACE")
    require(isinstance(p.map_sha256,str) and re.fullmatch(r"[0-9a-f]{64}",p.map_sha256), "INVALID_FILE_HASH")
    require(p.role in ("START","GOAL"), "INVALID_ROLE")
    require(type(p.key) is int and p.key==road.key and p.key>=0, "WRONG_PHYSICAL_RECORD")
    require(type(p.tag) is int and 0<=p.tag<1<<32, "INVALID_OPAQUE_TAG")
    require(type(p.offset) is Q and 0<p.offset<1,"NOT_INTERIOR")
    require(len(p.xy)==2 and all(type(v) is Q for v in p.xy), "INEXACT_GEOMETRY")
    require(road.a!=road.b and type(road.mm) is int and road.mm>0, "DEGENERATE_EDGE")
    require(road.point(p.offset)==p.xy,"OFFSET_XY_MISMATCH")


def carry(witness, got, roads):
    """Match the decoded consumer values to the producer, not host expected rows."""
    require(got.map_sha256==witness.map_sha256,"FILE_IDENTITY_CHANGED")
    require(got.namespace==witness.namespace=="S5_EDGE","WRONG_NAMESPACE")
    require(got.key==witness.key and got.key in roads,"WRONG_PHYSICAL_RECORD")
    require(got.role==witness.role,"ROLE_SWAPPED")
    require(got.tag==witness.tag,"OPAQUE_TAG_CHANGED")
    check_position(got,roads[got.key])
    check_position(witness,roads[witness.key])
    require((got.xy,got.offset)==(witness.xy,witness.offset),"PROJECTION_CHANGED")


def expected(roads,start,goal,legs):
    """Verify directed continuity and exact clipped bounds. No search/path generation."""
    require(start.role=="START" and goal.role=="GOAL","ROLE_SWAPPED")
    require(start.map_sha256==goal.map_sha256,"FILE_IDENTITY_CHANGED")
    require(bool(legs),"NO_TRAVERSAL")
    require(legs[0].key==start.key and legs[-1].key==goal.key,"WRONG_BOUNDARY_EDGE")
    require(legs[0].from_offset==start.offset and legs[-1].to_offset==goal.offset,"ENDPOINT_OFFSET_IGNORED")
    require(all(a.to_offset in (0,1) and b.from_offset in (0,1) for a,b in zip(legs,legs[1:])), "BROKEN_BOUNDARY")
    ps=None
    prev_node=None
    length=Q(0)
    for leg in legs:
        require(leg.key in roads,"UNKNOWN_EDGE")
        r=roads[leg.key]
        require(r.a!=r.b and type(r.mm) is int and r.mm>0,"DEGENERATE_EDGE")
        lo,hi=leg.from_offset,leg.to_offset
        require(type(lo) is Q and type(hi) is Q and 0<=lo<=1 and 0<=hi<=1 and lo!=hi,"INVALID_LEG")
        require(r.permits(leg.sign),"DIRECTION_NOT_ALLOWED")
        incoming_node=r.a_node if lo==0 else r.b_node if lo==1 else None
        require(ps is None or r.point(lo)==ps,"DISCONNECTED_GEOMETRY")
        require(ps is None or (prev_node is not None and prev_node==incoming_node),"DISCONNECTED_TOPOLOGY")
        ps=r.point(hi)
        prev_node=r.a_node if hi==0 else r.b_node if hi==1 else None
        length+=abs(hi-lo)*r.mm
    return Result(tuple(legs),int(legs[0].sign==1),int(legs[-1].sign==-1),length)


def validate(roads,start,goal,ingress_start,ingress_goal,result):
    """Accept matching synthetic measurements only; cannot attest source addresses."""
    carry(start,ingress_start,roads)
    carry(goal,ingress_goal,roads)
    e=expected(roads,start,goal,result.legs)
    require(all(type(i) is int and i in (0,1) for i in (result.start_side,result.goal_side)),"INVALID_SIDE")
    require((result.start_side,result.goal_side)==(e.start_side,e.goal_side),"WRONG_STORED_SIDE")
    require(type(result.length_mm) is Q and result.length_mm==e.length_mm,"WRONG_CLIPPED_DISTANCE")
    return e


def pos(road,role,t,tag=6):
    return Position(STABLE_MAP,"S5_EDGE",road.key,role,road.point(t),t,tag)

def reversed_leg(L):
    return Leg(L.key,L.to_offset,L.from_offset)

def matrix():
    first,second=Road(7,(0,0),(120,0),120_000,1,2),Road(4102,(120,0),(120,160),160_000,2,3)
    r={a.key:a for a in (first,second)}
    start,goal=pos(first,"START",Q(1,4)),pos(second,"GOAL",Q(5,8))
    legs=(Leg(7,Q(1,4),Q(1)),Leg(4102,Q(0),Q(5,8)))
    initial=expected(r,start,goal,legs)
    rs,rg=replace(goal,role="START"),replace(start,role="GOAL")
    both=tuple(reversed_leg(t) for t in legs[::-1])
    rev=expected(r,rs,rg,both)
    moved_start=pos(first,"START",Q(1,2))
    moved_goal=pos(second,"GOAL",Q(13,16))
    moved=(Leg(7,Q(1,2),Q(1)),Leg(4102,Q(0),Q(13,16)))
    cancellation=expected(r,moved_start,moved_goal,moved)
    mid1,mid2=pos(first,"START",Q(1,2)),pos(second,"GOAL",Q(1,2))
    goal_same=pos(first,"GOAL",Q(3,4))
    only_r={**r,first.key:replace(first,backward=False)}
    direct=expected(only_r,start,goal_same,(Leg(7,Q(1,4),Q(3,4)),))
    cases=[]
    def t(name,code,*,roads=r,a=start,b=goal,x=None,y=None,out=initial):
        x=a if x is None else x
        y=b if y is None else y
        try:
            actual=validate(roads,a,b,x,y,out)
        except Reject as e:
            verdict=str(e)
        else:
            verdict="PASS"
            assert actual==out
        assert verdict==code,(name,verdict,code)
        cases.append(dict(case=name,expected=code,observed=verdict,
                          roads=list(roads.values()),witness=(a,b),decoded_ingress=(x,y),route_output=out))
    t("exact_two_edges_forward","PASS")
    t("reverse_order_and_each_leg","PASS",a=rs,b=rg,out=rev)
    t("reported_forward_rows_reused_for_reverse","WRONG_BOUNDARY_EDGE",a=rs,b=rg,out=initial)
    t("reverse_uses_same_stored_side_labels","WRONG_STORED_SIDE",a=rs,b=rg,
      out=replace(rev,start_side=initial.start_side,goal_side=initial.goal_side))
    t("midpoint_key_only_alias","PROJECTION_CHANGED",x=mid1,y=mid2)
    t("same_key_as_node_not_edge","WRONG_NAMESPACE",x=replace(start,namespace="S0_NODE"))
    t("right_key_wrong_map","FILE_IDENTITY_CHANGED",x=replace(start,map_sha256=MAP_OTHER))
    t("right_map_and_geometry_wrong_raw_s5_key","WRONG_PHYSICAL_RECORD",x=replace(start,key=4102))
    t("right_xy_wrong_orientation_offset","OFFSET_XY_MISMATCH",x=replace(start,offset=Q(3,4)))
    t("start_goal_role_relabel","ROLE_SWAPPED",x=replace(start,role="GOAL"))
    t("opaque_tag_coercion","OPAQUE_TAG_CHANGED",x=replace(start,tag=start.tag^1))
    t("accurate_ingress_but_unclipped_output","ENDPOINT_OFFSET_IGNORED",
      out=replace(initial,legs=(Leg(7,Q(0),Q(1)),legs[-1])))
    t("accurate_ingress_and_stored_side_but_distance_unclipped","WRONG_CLIPPED_DISTANCE",
      out=replace(initial,length_mm=Q(280_000)))
    t("both_projections_change_but_clipped_total_cancels","PASS",a=moved_start,b=moved_goal,out=cancellation)
    t("same_keys_same_total_hide_stale_old_route","ENDPOINT_OFFSET_IGNORED",
      a=moved_start,b=moved_goal,out=initial)
    t("same_edge_positive_orientation","PASS",roads=only_r,b=goal_same,out=direct)
    t("same_edge_reverse_respects_synthetic_oneway","DIRECTION_NOT_ALLOWED",roads=only_r,
      a=replace(goal_same,role="START"),b=replace(start,role="GOAL"),
      out=Result((Leg(7,Q(3,4),Q(1,4)),),0,1,Q(60_000)))
    crossing={**r,second.key:replace(second,a_node=99)}
    t("coincident_vertices_with_different_node_identity","DISCONNECTED_TOPOLOGY",roads=crossing)
    swapped={**r,first.key:replace(first,a=first.b,b=first.a,a_node=first.b_node,b_node=first.a_node)}
    new_start=replace(start,offset=1-start.offset,map_sha256=MAP_OTHER)
    new_goal=replace(goal,map_sha256=MAP_OTHER)
    new_leg=Leg(first.key,1-start.offset,Q(0))
    flip_out=Result((new_leg,legs[1]),0,0,Q(190_000))
    t("stored_edge_reversal_transforms_offset_and_side","PASS",roads=swapped,
      a=new_start,b=new_goal,out=flip_out)
    t("stored_edge_reversal_requires_new_map_identity","FILE_IDENTITY_CHANGED",roads=swapped,
      a=new_start,b=new_goal,x=start,out=flip_out)
    t("stationary_same_edge_not_misreported_as_verified_travel","INVALID_LEG",roads=only_r,
      b=replace(start,role="GOAL"),out=Result((Leg(7,Q(1,4),Q(1,4)),),1,0,Q(0)))
    assert initial.length_mm==cancellation.length_mm==rev.length_mm==190_000
    assert start.xy!=moved_start.xy and goal.xy!=moved_goal.xy
    ga,gb=geometry(first,(30,4)),geometry(first,(30,-4))
    assert ga[:2]==gb[:2] and ga[-1]==1 and gb[-1]==-1
    tiny1,tiny2=geometry(first,(Q(301,10),0)),geometry(first,(Q(304,10),0))
    assert tiny1!=tiny2 and tuple(round(v) for v in tiny1[1])==tuple(round(v) for v in tiny2[1])
    return dict(scope=FOOTPRINT, release_gate="BLOCKED", expected_side_semantics=SIDE_DOC,
                case_count=len(cases),cases=cases, distance_cancellation_mm=initial.length_mm,
                lateral_separation=dict(positive=ga,negative=gb),
                rounding_counterexample=dict(first=tiny1,second=tiny2,
                    rounded_xy=[round(v) for v in tiny1[1]], requires_independent_native_quantization_contract=True))


def archived(report):
    """New narrow decision derived from a previously verified saved receipt only."""
    h=hashlib.sha256(report).hexdigest()
    require(h==ARCHIVE_SHA,"ARCHIVED_RECEIPT_HASH_CHANGED")
    d=json.loads(report)
    fresh=d["cases"]["known-mode-1"]; shifted=d["cases"]["shifted-mode-1"]
    f,s=fresh["native_startup"],shifted["native_startup"]
    require(len(f)==len(s)==2,"EXPECTED_TWO_BOUNDARIES")
    require(d["full_projected_position_handoff"] is False,"ARCHIVED_SCOPE_CHANGED")
    for a,b in zip(f,s):
        require(a["namespace"]==b["namespace"]=="S5_EDGE" and a["key"]==b["key"],
            "S5_RECORD_NOT_HELD_CONSTANT")
        require(a["original_projected_xy"]!=b["original_projected_xy"] and a["xy"]==b["xy"],
            "ARCHIVED_LOSS_CONTROL_NOT_REPRODUCED")
    require(fresh["rows"]==shifted["rows"] and len(shifted["rows"])==10,"ROWS_NOT_IDENTICAL")
    return dict(scope="SAVED_RECEIPT_CROSSCHECK_NOT_FRESH_OEM_EXECUTION",report_sha256=h,
                source_map_sha256=d["map_sha256"], physical_edge_keys=[x["key"] for x in f],
                changed_both_original_projections=True,changed_controller_ingress_xy_count=0,
                identical_native_rows=10,gate="BLOCKED_NONINJECTIVE_KEY_ONLY_CARRIER")


def default_json(x):
    if isinstance(x,Q):
        return [x.numerator,x.denominator]
    if isinstance(x,(Road,Position,Leg,Result)):
        return asdict(x)
    raise TypeError(type(x).__name__)


if __name__=="__main__":
    print(json.dumps(dict(synthetic=matrix(),archived=archived(Path(sys.argv[1]).read_bytes())),
                     default=default_json,sort_keys=True,indent=2))
