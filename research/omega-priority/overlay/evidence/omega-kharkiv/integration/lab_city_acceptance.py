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
    binding=physical_binding(a,raw,v,j,b)
    sectors=(len(b)+2047)//2048
    return dict(schema='ncdr-confluence-city-acceptance-diagnostic-v1',release='NO_GO',
       candidate_sha256=digest(b), candidate_receipt_sha256=digest(r), geometry_receipt_sha256=digest(g),
       actual_lab_inventory={CANDIDATE:{'sha256':digest(b),'bytes':len(b)},REPORT:{'sha256':digest(r),'bytes':len(r)}},
       native_resources_required=NATIVE_RESOURCES, verified_native_resources=[],
       lab_counts={k:j[k] for k in ('logical_edges','physical_S5','reciprocal_pairs')},
       sector_budget=dict(hypothetical_mp0_payload_floor=sectors,payload_bytes_per_sector=2048,
         mp0_padding_bytes=2048*sectors-len(b),full_image_required_data_frames=None,
         blank_usable_data_frames=None,fit='UNVERIFIED'),
       gates=gates, physical_binding=binding)

def physical_binding(a,raw,v,j,b):
    """Private occurrence-to-S5 join. Never infer street identity from its label."""
    import sys
    from collections import defaultdict
    from decimal import Decimal
    from xml.etree import ElementTree as ET
    from lab_transport_obligations import audit,xml_tags
    from lab_confluence import parts,inflate,read
    sys.path.insert(0,str(a.base.resolve()/'evidence/omega-phoenix/transport'))
    from vincenty import metres
    from ncdr234_length_encoder import encode_mm
    tr=audit(raw,v,j)
    doc=ET.fromstring(raw)
    kept={(w,i) for w,i,*_ in v['report']['source']['retained_way_segment_node_ids']+j['restored_source_incidence']}
    coords={int(n.get('id')):tuple(Decimal(n.get(k)) for k in ('lon','lat')) for n in doc.findall('node')}
    source={}
    labels={}
    neighbors=defaultdict(list)
    adjacency=defaultdict(list)
    for way in doc.findall('way'):
        w=int(way.get('id'))
        name=xml_tags(way).get('name')
        ids=[int(x.get('ref')) for x in way.findall('nd')]
        for i,(u,t) in enumerate(zip(ids,ids[1:])):
            if (w,i) not in kept:continue
            pts=(coords[u],coords[t])
            xy=tuple(tuple(round(z*100000) for z in p) for p in pts)
            key=tuple(sorted((u,t)))
            require(key not in source,'parallel source pair; explicit witness required')
            labels[u],labels[t]=xy
            neighbors[u].append(t)
            neighbors[t].append(u)
            adjacency[u].append(xy[1])
            adjacency[t].append(xy[0])
            mm=round(1000*metres(*pts))
            source[key]=(w,i,u,t,xy,name,mm,encode_mm(mm))
    require(len(source)==len(kept),'lost retained source')
    _,rows,_,streams=parts(b)
    copies=defaultdict(list)
    owner={}
    signatures={(p,tuple(sorted(adjacency[n]))):n for n,p in labels.items()}
    groups=defaultdict(list)
    for n,p in labels.items():groups[p,tuple(sorted(adjacency[n]))].append(n)
    ambiguous={k for k,lst in groups.items() if len(lst)>1}
    def second(n):
        return sorted((labels[m],sorted(adjacency[m])) for m in neighbors[n])
    single={}
    for n,p in labels.items():single[p]=None if p in single else n
    total_nodes=0
    for parcel,(row,z) in enumerate(zip(rows,streams,strict=True)):
        g=read(inflate(z,row[5]))
        total_nodes+=len(g['coordinates'])
        stars=defaultdict(list)
        adj=defaultdict(list)
        def points(e):
            return tuple(g['secondary' if foreign else 'coordinates'][idx] for foreign,idx in e['ends'])
        for e in g['edges']:
            xy=points(e)
            for side,(foreign,idx) in enumerate(e['ends']):
                if not foreign:
                    stars[idx].append(xy[1-side])
                    adj[idx].append(e['ends'][1-side])
        local_ids={}
        for idx,p in enumerate(g['coordinates']):
            sig=(p,tuple(sorted(stars[idx])))
            require(sig in signatures,'source star mismatch')
            if sig in ambiguous:
                require(not any(f for f,k in adj[idx]),'ambiguous external peer')
                witness=sorted((g['coordinates'][k],sorted(stars[k])) for f,k in adj[idx])
                hits=[n for n in groups[sig] if second(n)==witness]
                require(len(hits)==1,'indistinguishable two-hop stars')
                local_ids[idx]=hits[0]
            else:local_ids[idx]=signatures[sig]
        for eid,e in enumerate(g['edges']):
            xy=points(e)
            pair=tuple(single.get(g['secondary'][idx]) if f else local_ids[idx] for f,idx in e['ends'])
            require(None not in pair,'ambiguous external slot')
            key=tuple(sorted(pair))
            require(key in source,'unknown physical pair')
            w,i,u,t,original,name,mm,word=source[key]
            require(e['length_word']==word,'S5 length differs from source')
            local=[]
            for (foreign,idx),n in zip(e['ends'],pair,strict=True):
                if foreign:continue
                slot=(parcel,idx)
                require(owner.setdefault(n,slot)==slot,'source node split across physical keys')
                local.append(n)
            require(local,'two foreign endpoints')
            copies[key].append((parcel,eid,pair==(u,t),local))
    require(len(owner)==len(set(owner.values()))==total_nodes,'merged or unreferenced physical nodes')
    ledger=[]
    for key,(w,i,u,t,xy,name,mm,word) in source.items():
        phys=copies[key]
        require(sorted(n for *_,nodes in phys for n in nodes)==sorted([u,t])
                and {p for p,*_ in phys}=={owner[u][0],owner[t][0]}
                and len(phys)==len({owner[u][0],owner[t][0]}),'nonreciprocal ownership')
        ledger.append((w,i,name,u,t,owner[u],owner[t],mm,word,phys))
    ledger.sort()
    require(sum(map(len,copies.values()))==j['physical_S5'] and
            len(ledger)+j['reciprocal_pairs']==j['physical_S5'],'S5 count mismatch')
    result=dict(scope='LAB_S5_ONLY_NOT_ADDRESS_IDENTITY_OR_ROUTING',two_hop_groups=len(ambiguous),nodes=len(owner),occurrences=len(ledger),
        named_occurrences=sum(bool(r[2]) for r in ledger),distinct_raw_labels=len({r[2] for r in ledger if r[2]}),
        logical_millimetres=sum(r[7] for r in ledger),physical_words_checked=j['physical_S5'],
        reciprocal_pairs=j['reciprocal_pairs'],restriction_inventory=tr['by_relation_status'],
        binding_sha256=digest(json.dumps([digest(b),digest(raw),ledger],separators=(',',':')).encode()))
    if a.detail:result['private_occurrence_rows']=ledger
    return result
