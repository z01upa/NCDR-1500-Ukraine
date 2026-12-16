"""Generate a non-promoting release gap overlay for the pinned 947b transaction."""
import hashlib, json, sys
from pathlib import Path

EXPECTED='3c36624e79a8da06d113ed77b0a624b439070612f37ec97dfcd147b9a59e3117'
ADDRESS='omega-single-revision/address/REBIND.json'
CITY='omega-unification/address/multipage.py'
GAPS={
'RD':(ADDRESS,'Sharded 947b laboratory tables have no stock city-scale road ordinal contract or S8 records.',
      'Reader verifies globally unique road identities and every RD reference from the same CTY/IOF/IL/S8/MP0, across native pages.'),
'CT':(CITY,'Detached bounded emitter, no native citywide address table bound to 947b.',
      'Native city keys resolve exactly the same city ordinals as CTY, including boundary and cross-page queries.'),
'CL':(CITY,'Detached bounded emitter; no proof of citywide native name and lookup ordering.',
      'Validate all CT references to CL and authoritative display names in the stock city selector.'),
'RT':(CITY,'Detached verifier rejects above 1024 rows; this is not a native bound.',
      'Independently reconstruct the complete road-key trie and verify all RD links and multi-page native prefix queries.'),
'RL':(CITY,'Bounded ordinal reader only; no exact 947b-wide native street-list transaction.',
      'Validate stock city-to-street lists against RD/RT, overflow, ambiguity and empty/missing cases.'),
'IOF':(ADDRESS,'The physical rebinding output contains zero S8 entries; no native 947b IOF lookup linkage.',
      'Verify every generated selector reaches intended legal physical S5 and associated IL records without inferred offsets.'),
'IL':(ADDRESS,'No emitted 947b stock candidate list aligned to physical edge identity and IOF.',
      'Verify complete native list traversal including final rows, boundary reads and duplicate/foreign edge rejection.'),
'FEA':('omega-genesis-final/graphics/fea_headers.py','Stock headers/pitches characterized; no complete 947b native writer/consumer proof.',
       'Read back full same-revision city geometry, show CID at multiple scales and prove no gaps or duplicate rendering.'),
'PDX':('visual/pdx_spatial_writer.py','Stock spatial section is reproducible but not a full compiled 947b regional resource.',
       'Rebuild consistent primary and spatial sections with valid category/city/offset dependencies and prove native POI query.'),
}
def build(acceptance):
    raw=acceptance.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=EXPECTED:
        raise ValueError('invalid baseline receipt')
    baseline=json.loads(raw)
    receipt=baseline['receipt']
    count=len(baseline['transaction_sha256_by_file'])
    if set(receipt['missing'])!=set(GAPS) or count!=6 or receipt['staged']!=3 or receipt['native_accepted']!=0 or receipt['release_allowed']:
        raise ValueError('baseline scope drift')
    return dict(schema='947b-missing-resource-gap-overlay-v1', mp0_sha256=receipt['mp0'],
                baseline_sha256=EXPECTED, gate_pins=count, pinned_lab_resources=receipt['staged'],
                pinned_nonresource_receipts=count-receipt['staged'], native_accepted=0, release='NO_GO',
                missing={k:dict(reference=v[0],structural_blocker=v[1],closure=v[2],
                                supplemental_lab=[],
                                native_acceptance='NOT_EXECUTED') for k,v in GAPS.items()},
                supplemental_policy='Attach detached lab proof with path, sha256, revision, and scope; never count it as installed, structurally closed or native accepted.')
if __name__=='__main__':
    print(json.dumps(build(Path(sys.argv[1])),indent=2,sort_keys=True))
