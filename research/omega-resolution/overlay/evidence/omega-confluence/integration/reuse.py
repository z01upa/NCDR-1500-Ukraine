"""Invalidate evidence on changed acceptance identity; deliberately cannot promote."""
from collections.abc import Mapping
import hashlib
import json
import re
import sys

HEX=re.compile("[0-9a-f]{64}")
PROOF={
 "source_provenance": ((),"source polygon"),
 "structural_readback": (("source_provenance",),"source polygon geometry resources"),
 "transport_readback": (("structural_readback",),"source polygon geometry resources transport_policy metric"),
 "native_registration": (("structural_readback",),"source polygon geometry resources runtime"),
 "native_route": (("transport_readback","native_registration"),"source polygon geometry resources transport_policy metric runtime"),
 "cid_guidance": (("native_route",),"source polygon geometry resources transport_policy metric runtime"),
 "optical_reference": ((),"original_media"),
 "media_layout": (("optical_reference","structural_readback"),"source polygon geometry resources original_media layout"),
 "stationary_acceptance": (("media_layout","native_route","cid_guidance"),"source polygon geometry resources transport_policy metric runtime original_media layout image recorded_readback receiver"),
}

# A transaction may change final MP0 without changing the parent geometry,
# metric labels or a stale manifest. Independent source/media proofs survive.
INDEPENDENT = {"source_provenance", "optical_reference"}
PROOF = {gate: (deps, fields if gate in INDEPENDENT else fields + " final_mp0")
         for gate, (deps, fields) in PROOF.items()}

def binding(gate,state):
    dependencies,keys=PROOF[gate]
    selected={}
    for k in keys.split():
        v=state.get(k)
        if not isinstance(v,str) or not HEX.fullmatch(v): return None
        selected[k]=v
    raw=json.dumps({'gate':gate,'inputs':selected},sort_keys=True,separators=(',',':'))
    return hashlib.sha256(raw.encode()).hexdigest()

def compare(previous,candidate,verified_previous):
    # verified_previous is a list from already accepted evidence; never trust a self-attested status.
    accepted=set(verified_previous)
    out={}
    for gate,(deps,_) in PROOF.items():
        before,after=binding(gate,previous),binding(gate,candidate)
        if before is None or after is None: reason='IDENTITY_MISSING'
        elif before!=after: reason='IDENTITY_CHANGED'
        elif any(out[dep]!='UNCHANGED' for dep in deps):reason='UPSTREAM_EVIDENCE_RESET'
        elif gate not in accepted:reason='UNVERIFIED'
        else:reason='UNCHANGED'
        out[gate]=reason
    return {'release':'NO_GO','disposition':out}

if __name__=='__main__':
    data=json.load(sys.stdin)
    print(json.dumps(compare(data['previous'],data['candidate'],data['verified_previous']),sort_keys=True))
    raise SystemExit(2)
