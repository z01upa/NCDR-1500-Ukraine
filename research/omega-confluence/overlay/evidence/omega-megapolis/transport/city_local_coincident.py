"""Try source-identity-preserving same-XY repairs in existing lab parcels only."""
from collections import Counter,defaultdict,deque
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import sys
from xml.etree import ElementTree as ET
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import parcel_bytes
from osm_lab import derive,plan

def need(condition,message):
    if not condition:raise ValueError(message)

def pointkey(x,y):
    return (round(Decimal(x)*100000),round(Decimal(y)*100000))

def read_proven_receipt(source,raw,manifest):
    expected=manifest['report']['artifact']
    need(manifest['release']=='NO_GO' and manifest['gates']['STRUCTURAL_READBACK']=='PASS','expected lab receipt')
    need(sha256(source).hexdigest()==manifest['inputs']['source_sha256'],'source digest mismatch')
    need(sha256(raw).hexdigest()==expected['sha256'],'MP0 digest mismatch')
    q,pairs,graph,s=derive(source,manifest['inputs']['bbox'])
    need(s==manifest['report']['source'],'source derivation differs')
    partitions=plan(graph,max_raw=manifest['report']['partition_projected_budget'])['parcels']
    owners={n['id']:p['key'][0] for p in partitions for n in p['nodes']}
    key_per_shape={frozenset(q[n['id']] for n in p['nodes']):p['key'][0] for p in partitions}
    _,rows,_,streams=parts(raw)
    old_parcels={}
    for row,z in zip(rows,streams,strict=True):
        g=read(inflate(z,row[5]))
        key=key_per_shape[frozenset(g['coordinates'])]
        need(key not in old_parcels,'duplicate parcel binding')
        old_parcels[key]=g
    need(len(old_parcels)==len(partitions),'partition replay incomplete')
    return q,pairs,s,owners,old_parcels

def try_recover(source,raw,manifest,*, accepted_payload=None):
    q,pairs,s,owner,old=read_proven_receipt(source,raw,manifest)
    # Include all in-bbox candidate classes in source degree; do not discard
    # an inconvenient incidence merely to fit the local four-reference writer.
    reasons={(w,i):why for w,i,why in s['excluded_segments'] if why not in ('outside_bbox','self_loop')}
    doc=ET.fromstring(source)
    ways={int(w.attrib['id']):[int(n.attrib['ref']) for n in w.findall('nd')] for w in doc.findall('way')}
    rejected={k:tuple(ways[k[0]][k[1]:k[1]+2]) for k in reasons}
    degree=Counter(n for e in (*pairs.values(),*rejected.values()) for n in e)
    todo={k:e for k,e in rejected.items() if reasons[k]=='ambiguous_quantization'}
    involved={n for e in todo.values() for n in e}
    newxy={int(n.attrib['id']):pointkey(n.attrib['lon'],n.attrib['lat']) for n in doc.findall('node')
              if int(n.attrib['id']) in involved}
    groups=defaultdict(list)
    for n,xy in newxy.items():groups[xy].append(n)
    constraints=defaultdict(set)
    for a,b in todo.values():constraints[a].add(b);constraints[b].add(a)
    for ns in groups.values():
        # Constraints are NOT serialized connections. They only force identical
        # quantization groups to be considered as a single admission decision.
        for n in ns[1:]:
            constraints[ns[0]].add(n);constraints[n].add(ns[0])
    missing_other={n for k,e in rejected.items() if k not in todo for n in e}
    pending=set(constraints); found=[]; excluded=Counter()
    for n in sorted(pending.copy()):
        if n not in pending:continue
        stack=[n]; members=set()
        while stack:
            i=stack.pop()
            if i not in pending:continue
            pending.remove(i);members.add(i);stack.extend(constraints[i])
        edges=[(k,e) for k,e in todo.items() if e[0] in members]
        anchors={owner[i] for i in members if i in owner}
        if any(newxy[a]==newxy[b] for _,(a,b) in edges):why='zero_after_quantization'
        elif max(degree[n] for n in members)>4:why='source_degree_above_four'
        elif missing_other & members:why='overlaps_other_unencoded_incidence'
        elif not anchors:why='no_existing_parcel_anchor'
        elif len(anchors)!=1:why='would_require_multiple_anchor_parcels'
        else:
            found.append((next(iter(anchors)),members,edges))
            continue
        excluded[why]+=len(edges)
    additions=defaultdict(list)
    for parcel,members,edges in found:additions[parcel].extend(edges)
    kept=0; tested={}; clean=Counter()
    coords={int(n.attrib["id"]):tuple(Decimal(n.attrib[f]) for f in ("lon","lat"))
            for n in doc.findall("node") if accepted_payload is not None and int(n.attrib["id"]) in involved}
    for part,items in sorted(additions.items()):
        g=old[part]
        by_xy={q[i]:i for i,p in owner.items() if p==part}
        local_ids=[by_xy[tuple(xy)] for xy in g['coordinates']]
        new_ids={i for _,e in items for i in e if i not in owner}
        all_ids=sorted(set(local_ids)|new_ids,key=lambda i:(q[i] if i in q else newxy[i],i))
        slot={i:j for j,i in enumerate(all_ids)}
        local=[q[i] if i in q else newxy[i] for i in all_ids]
        external=[tuple(xy) for xy in g['secondary']]
        edges=[tuple((f,i if f else slot[local_ids[i]]) for f,i in e['ends']) for e in g['edges']]
        edges.extend(tuple((False,slot[i]) for i in edge) for _,edge in items)
        try:
            payload=parcel_bytes(local,external,edges,lab_local_coincident=True)
            reread=read(payload)
            need(reread['coordinates']==local and reread['secondary']==external,'changed geometry')
            need([e['ends'] for e in reread['edges']]==[list(e) for e in edges],'keyed topology lost')
        except (ValueError,KeyError) as err:
            clean[str(err)]+=len(items)
            continue
        if accepted_payload is not None:
            accepted_payload(part,g,payload,items,local_ids,all_ids,coords)
        kept+=len(items);tested[part]={'extra_edges':len(items),'structural_payload_bytes':len(payload)}
    need(kept+sum(excluded.values())+sum(clean.values())==len(todo),'missing exclusion accounting')
    return {
        'source_sha256':sha256(source).hexdigest(),'base_sha256':sha256(raw).hexdigest(),
        'scope':'bounded source-bbox, strictly local parcel payload proofs only; not a new MP0',
        'total_same_xy_withheld':len(todo),'edges_represented_in_checked_local_payloads':kept,
        'affected_parcels_with_valid_payloads':len(tested),'blocked_before_encoding':excluded,
        'blocked_by_local_writer_or_readback':clean,'native_routing_confirmed':False,'release':'NO_GO',
    }

if __name__=='__main__':
    source,mp0,receipt=map(Path,sys.argv[1:])
    print(json.dumps(try_recover(source.read_bytes(),mp0.read_bytes(),json.loads(receipt.read_bytes())),sort_keys=True,indent=2))
