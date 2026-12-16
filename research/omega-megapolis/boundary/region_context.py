"""Generate a source-level boundary context overlay, never an address compiler."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

from shapely.geometry import shape
from boundary_gate import SOURCE, BOUNDARY, include_attached, segment_policy


def check_address_assignment(candidates, scoped, address_anchors):
    """Fail closed: no city assignment from an external edge or bare street match.

    address_anchors maps independently verified address source IDs to exact original
    occurrences. It is deliberately NOT synthesized from segment topology, nearby
    coordinates, road names, or source node membership alone (crossing/stacked ways).
    """
    for identity, edge in candidates:
        if scoped.get(edge) not in {"MUNICIPAL_CORE", "MUNICIPAL_CROSSING"}:
            raise ValueError("external or unknown segment leaked into city address index")
        if address_anchors.get(identity) != edge:
            raise ValueError("city address lacks verified original occurrence binding")


def context(edges,kinds):
    seed={k for k,v in kinds.items() if v in {"contained","crossing"}}
    allowed=include_attached(edges,seed)
    tags={"contained":"MUNICIPAL_CORE","crossing":"MUNICIPAL_CROSSING",
          "touch_only":"EXTERNAL_DEPENDENCY","exterior":"EXTERNAL_DEPENDENCY",
          "degenerate_xy":"UNENCODABLE_DEGENERATE"}
    return {k:tags[kinds[k]] for k in sorted(allowed)}


def run(s,p):
    if (sha256(s).hexdigest(), sha256(p).hexdigest())!=(SOURCE,BOUNDARY):
        raise ValueError("unpinned source or boundary")
    feature,=json.loads(p)["features"]
    poly=shape(feature["geometry"])
    if poly.is_empty or not poly.is_valid or poly.geom_type not in ("Polygon","MultiPolygon"):
        raise ValueError("invalid polygon")
    edges,kinds=segment_policy(ET.fromstring(s),poly)
    scope=context(edges,kinds)
    digest=sha256()
    cities=Counter()
    for (way,ordinal),kind in scope.items():
        digest.update(json.dumps([way,ordinal,*edges[way,ordinal],kind],separators=(",",":")).encode()+b"\n")
        cities[kind]+=1
    return dict(source_sha256=SOURCE,boundary_sha256=BOUNDARY,
                classification_sha256=digest.hexdigest(),categories=cities,
                city_address_anchors_validated=0,city_address_assignments_emitted=0,
                native_geometry_encoded=False,transport_admitted=False,release="NO_GO")


def selftest():
    # Different node IDs remain distinct, even if coordinate geometry would agree.
    edges={(1,0):(1,2),(1,1):(2,3),(2,0):(3,4),(2,1):(4,5),(3,0):(90,91)}
    kinds=dict(zip(edges,("contained","crossing","exterior","degenerate_xy","exterior")))
    scope=context(edges,kinds)
    assert scope=={(1,0):"MUNICIPAL_CORE",(1,1):"MUNICIPAL_CROSSING",
                   (2,0):"EXTERNAL_DEPENDENCY",(2,1):"UNENCODABLE_DEGENERATE"}
    check_address_assignment([("a",(1,0)),("b",(1,1))],scope,{"a":(1,0),"b":(1,1)})
    for placement in ((2,0),(2,1),(3,0),(1,1)):
        try: check_address_assignment([("a",placement)],scope,{"a":(1,0)})
        except ValueError: pass
        else: raise AssertionError("unproved city assignment admitted")
    print("REGION_CONTEXT_SELFTEST_PASS")


if __name__=="__main__":
    if sys.argv[1:]==["--selftest"]:
        selftest()
    else:
        s,p=map(Path,sys.argv[1:])
        print(json.dumps(run(s.read_bytes(),p.read_bytes()),indent=2,sort_keys=True))
