"""Evidence-bound diagnostic acceptance for CONFLUENCE city. Cannot authorize a release."""
import json
from pathlib import Path
from lab_confluence import CANDIDATE,REPORT,SUFFIX
from lab_transport_obligations import load_pinned,digest
from lab_metric import require

NATIVE_RESOURCES=('MP0','RT','RD','CTY','CT','CL','RL','IOF','IL','FEA','PDX','ZONE.CFG')

def from_args(a,raw,inputs):
    require(a.out.is_dir() and not a.out.is_symlink() and a.out.name.endswith(SUFFIX)
            and {x.name for x in a.out.iterdir()}=={CANDIDATE,REPORT},'not a built CONFLUENCE lab pair')
    b=load_pinned(a.out/CANDIDATE,a.confluence_sha256)
    r=load_pinned(a.out/REPORT,a.confluence_receipt_sha256)
    j=json.loads(r)
    require(j['schema']=='ncdr-confluence-local-metric-lab-v1' and j['candidate_sha256']==digest(b)
            and j['candidate_bytes']==len(b) and j['inputs']==inputs and digest(raw)==inputs['source_sha256']
            and j['release']=='NO_GO' and not j['navigation_ready'] and not j['native_route'],
            'receipt and MP0 not in one non-driveable transaction')
    counts=j['summary']
    pending=sum(counts['blocked_before_encoding'].values())+sum(counts['blocked_by_local_writer_or_readback'].values())
    # The source geometry exclusions are pinned separately, not inferred from the count
    # in the local-coincidence receipt, which excludes high-degree rows.
    require(a.geometry_base is not None and a.geometry_base.is_dir() and not a.geometry_base.is_symlink(),
            'geometry receipt required')
    g=load_pinned(a.geometry_base/'LAB_REVISION.json',a.geometry_receipt_sha256)
    v=json.loads(g)
    require(digest(g)==j['geometry_receipt_sha256'] and v['inputs']==inputs
            and v['report']['artifact']['sha256']==j['geometry_sha256'],
            'geographic receipt belongs to another revision')
    original=v['report']['source']['excluded_segments']
    recovered=j['restored_source_incidence']
    ex={(w,i) for w,i,_ in original}; rr={(w,i) for w,i,*_ in recovered}
    require(len(ex)==len(original) and len(rr)==len(recovered) and rr<=ex and len(ex-rr)>=pending,
            'invalid source coverage reconciliation')
    def state(value, reason):return dict(state=value, reason=reason)
    gates={
      'geographic_coverage':state('PARTIAL',f'{len(ex-rr)} source occurrences omitted on this lab build'),
      'topology_and_physical_lengths':state('PARTIAL','Independent structural readback and experimental metric only'),
      'native_vehicle_policy':state('BLOCKED','No same-revision proof of turns, legal directions, access or native weights'),
      'complete_native_resources_and_addresses':state('BLOCKED','Only lab MP0 and its receipt are in this transaction'),
      'provider_registration_and_dbversion':state('BLOCKED','No same-device original open/use/close/reopen or native candidate registration trace'),
      'exact_colocation_and_automatic_route':state('BLOCKED','No native no-adapter route or verified car approach for Kosmichna 23'),
      'fea_cid_and_stock_guidance':state('BLOCKED','No native rendering or guidance for this revision'),
      'independent_release_acceptance':state('BLOCKED','Structural replay of lab MP0 is not independent acceptance of the full resource set'),
      'media_compatibility_and_capacity':state('BLOCKED','Unknown full layout and blank profile; no authenticated optical reference'),
      'stationary_device_check':state('DEFERRED','Requires software admission, a final image and separate owner approval'),
    }
    sectors=(len(b)+2047)//2048
    return dict(schema='ncdr-confluence-city-acceptance-diagnostic-v1',release='NO_GO',
       candidate_sha256=digest(b), candidate_receipt_sha256=digest(r), geometry_receipt_sha256=digest(g),
       actual_lab_inventory={CANDIDATE:{'sha256':digest(b),'bytes':len(b)},REPORT:{'sha256':digest(r),'bytes':len(r)}},
       native_resources_required=NATIVE_RESOURCES, verified_native_resources=[],
       lab_counts={k:j[k] for k in ('logical_edges','physical_S5','reciprocal_pairs')},
       sector_budget=dict(hypothetical_mp0_payload_floor=sectors,payload_bytes_per_sector=2048,
         mp0_padding_bytes=2048*sectors-len(b),full_image_required_data_frames=None,
         blank_usable_data_frames=None,fit='UNVERIFIED'),
       gates=gates)
