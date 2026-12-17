"""One-parcel, two distinct same-XY keys; isolated structural witness only."""
import json
from hashlib import sha256
from unittest.mock import patch
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs
from tools.ncdr231_link import NATIVE_INTERPARCEL_LINKER as writer
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def proof():
    nodes = [(3622000,5001000),(3622001,5001000),(3622001,5001000),(3622002,5001000)]
    edges=[((False,0),(False,1)),((False,2),(False,3))]
    try: writer.parcel_bytes(nodes,[],edges)
    except ValueError as e: assert "collision" in str(e)
    else: raise AssertionError("unmodified writer unexpectedly accepted duplicate XY")
    # Only replace the bounded lab writer's coordinate-admission guard; no OEM or
    # verifier patch. One equal-X/equal-Y zero delta is explicitly serialized.
    with patch.object(writer,'new_s0',lambda pts:encode_s0_runs([pts])):
        raw=writer.parcel_bytes(nodes,[],edges)
        altered=writer.parcel_bytes(nodes,[],[((False,0),(False,1)),((False,1),(False,3)),((False,2),(False,3))])
    g=read(raw); h=read(altered)
    assert list(g['nodes'])==[0,1,2,3] and g['coordinates']==nodes
    assert g['nodes'][1]['refs']==[0] and g['nodes'][2]['refs']==[1]
    assert [e['ends'] for e in g['edges']]==[list(e) for e in edges]
    assert h['coordinates']==g['coordinates'] and len(h['nodes'][1]['refs'])==2
    # The connected variant has the same XY and four keys, but a different
    # incidence graph because an explicit inter-key edge was introduced.
    return dict(status='DETACHED_LAB_ONLY',same_xy_key_ordinals=[1,2],topology_edges=2,
      distinct_components=2,duplicate_xy_preserved=True,alias_only_on_explicit_link=True,
      payload_sha256=sha256(raw).hexdigest(),payload_bytes=len(raw),
      native_acceptance=False,cross_parcel_external_identity=False,release='NO_GO')

if __name__=='__main__':
    print(json.dumps(proof(),indent=2,sort_keys=True))
