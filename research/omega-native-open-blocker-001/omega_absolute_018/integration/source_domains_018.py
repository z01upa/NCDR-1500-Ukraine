"""Normalize exact reviewed fictional fixtures into independently mutable inputs.

No geographic or address inference. POI site-to-claim joins are explicit and
must keep the claimed edge/side/coordinate. The joined number is wire input,
not an alternative proof for source addresses.
"""
from pathlib import Path
import re

from lab_build_018 import encode,parse,read,require,sha,write,checkdir,fresh

ROADS_SHA="d2af8b9d03c4608586dacd1815a23019520e47543ac735e48e28b9e8892cec83"
CIVIC_SHA="1c859cb47cc059be98cf465a324f55c9086b2630b2e633af51798b3574611cd4"
PROFILE="fictional-017-extension; not a real or drivable map"
DOMAINS=("roads","addresses","admin","poi","graphics")
ATTESTATION_SCHEMA="omega017-explicit-fictional-approaches-v1"
REFERENCE={"WEST-EVEN":"WEST_EVEN","WEST-ODD":"WEST_ODD",
           "MID-SPUR":"ORCHARD_EVEN","EAST-CHECK":"THROUGH_EVEN"}


def parse_inputs(root):
    root=Path(root)
    checkdir(root)
    want={n+".json" for n in DOMAINS}
    require({p.name for p in root.iterdir()}==want,"missing or unexpected source domain")
    return {n:read(root/(n+".json"),400_000) for n in DOMAINS}


def setup(base):
    src=Path(base)/"research/omega-native-open-blocker-001/omega_absolute_017"
    rb=read(src/"road/ROAD-FIXTURE-017.json")
    cb=read(src/"resources/ATTESTATIONS-017.fixture.json")
    require(sha(rb)==ROADS_SHA and sha(cb)==CIVIC_SHA,"immutable fixture source mismatch")
    roads,old=parse(rb),parse(cb)
    require(old["source_road_fixture_sha256"]==ROADS_SHA,"wrong fixture ancestry")
    claims=roads.pop("address_claims")
    sites=old["sites"]
    for row in sites:
        if row[0] in REFERENCE:
            address=next(x for x in claims if x["claim"]==REFERENCE[row[0]])
            require(row[4]==address["edge"] and row[7]==address["xy"] and
                    row[8:]==[address["number"],address["side"]],"explicit fixture approach changed")
            row[8]=None
    for c in old["categories"]:
        for kind in ("primary","secondary"):
            for row in c[kind]:
                if row[0] in REFERENCE:
                    row[1]=None
    return {"roads":roads,
            "addresses":{"scope":PROFILE,"claims":claims},
            "admin":{"scope":PROFILE,"cities":old["cities"],"corners":old["corners"]},
            "poi":{"scope":PROFILE,"bounds":old["bounds"],"sites":sites,
                   "house_claims":REFERENCE,"categories":old["categories"]},
            "graphics":{"scope":PROFILE,"label_policy":"full-name"}}


def seed(base,dst):
    dst=Path(dst)
    checkdir(dst.parent)
    fresh(dst)
    source=setup(base)
    dst.mkdir(mode=0o700)
    for n,v in sorted(source.items()):
        write(dst/(n+".json"),encode(v))
    return source


def input_of(deps,k):
    return parse(deps[k]["INPUT.json"])


def scoped_dict(obj, keys):
    require(type(obj) is dict and set(obj)==set(keys)|{"scope"} and obj["scope"]==PROFILE,
            "unsupported fictional source domain")
    return obj


def graphic_policy(graphics):
    v=scoped_dict(graphics,("label_policy",))
    require(v["label_policy"] in ("full-name","reviewed-first-word"),"unproved label policy")
    return v["label_policy"]


def address_claims(doc):
    a=scoped_dict(doc,("claims",))["claims"]
    require(type(a) is list and all(type(x) is dict for x in a),"explicit address claims required")
    return a


def admin_record(doc):
    scoped_dict(doc,("cities","corners"))
    require(type(doc["cities"]) is list and type(doc["corners"]) is list,"explicit administration required")
    return doc


def join_intent(road,admin,poi):
    admin_record(admin)
    scoped_dict(poi,("bounds","sites","house_claims","categories"))
    require(type(poi["sites"]) is list and 1<=len(poi["sites"])<=128 and
            type(poi["categories"]) is list and 1<=len(poi["categories"])<=10 and
            type(poi["house_claims"]) is dict and len(poi["house_claims"])<=128,
            "bounded explicit POI schema")
    claims={row["claim"]:row for row in road["addresses"]}
    confirmed={}
    refs=poi["house_claims"]
    sites=[]
    seen=set()
    for row in poi["sites"]:
        require(type(row) is list and len(row)==10 and type(row[0]) is str and row[0] not in seen,
                "unidentified or repeated POI site")
        ident,_,_,part,edge,_,_,xy,q,side=row
        seen.add(ident)
        c=claims.get(refs.get(ident))
        require(q is None and ((ident not in refs and side is None)
                or (c is not None and (c["part"],c["edge"],c["xy"],c["side"])==(part,edge,xy,side))),
                "POI site does not have an exact named approach")
        if c is not None:
            confirmed[ident]=c["number"]
            row=[*row[:8],c["number"],side]
        sites.append(row)
    require(set(refs)==set(confirmed) and len(set(refs.values()))==len(refs),
            "orphaned or repeated site-to-address reference")
    categories=[]
    for c in poi["categories"]:
        require(type(c) is dict and set(c)=={"code","declared","mode","name","pitch","primary","secondary"},
                "unknown POI category declaration")
        d=dict(c)
        for kind in ("primary","secondary"):
            require(type(c[kind]) is list and len(c[kind])<=128,"unbounded POI category")
            rows=[]
            for row in c[kind]:
                require(type(row) is list and len(row)==4 and type(row[0]) is str and row[0] in seen,
                        "no explicit POI entry evidence")
                ident,q,s2,s3=row
                require((q is None)==(ident in confirmed),"civic POI number must come from confirmed S8")
                rows.append([ident,confirmed.get(ident,q),s2,s3])
            d[kind]=rows
        categories.append(d)
    return {"schema":ATTESTATION_SCHEMA,"scope":PROFILE,
            "source_road_fixture_sha256":road["source_sha256"],
            "cities":admin["cities"],"corners":admin["corners"],
            "bounds":poi["bounds"],"sites":sites,"categories":categories}
