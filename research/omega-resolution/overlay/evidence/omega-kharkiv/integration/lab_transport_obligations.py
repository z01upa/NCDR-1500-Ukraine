"""Read-only OSM transport obligation crosswalk on an exact CONFLUENCE transaction."""
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import sys
from xml.etree import ElementTree as ET

from lab_metric import pinned,require
from lab_confluence import CANDIDATE,REPORT,SUFFIX

def digest(b):return sha256(b).hexdigest()

def relevant(k):
    return (k.split(':')[0] in {'oneway','access','motor_vehicle','motorcar','vehicle','junction',
                               'maxspeed','maxheight','maxweight','maxwidth','maxaxleload','lanes'}
            or k=='highway' or k.startswith('turn:'))

def restriction(tags):
    return (tags.get('type','').split(':')[0]=='restriction'
            or any(k.split(':')[0]=='restriction' for k in tags))

def relation_status(members,ways,nodes,all_at,kept_at):
    by_role=defaultdict(list)
    for m in members:by_role[m[0]].append(m[1:])
    src,dst,via=(by_role[k] for k in ('from','to','via'))
    if not (src and dst and via) or any(t!='way' for t,_ in src+dst):
        return 'MEMBER_ROLES_UNSUPPORTED_OR_ABSENT'
    if any(w not in ways for _,w in src+dst) or any(
            (t=='way' and j not in ways) or (t=='node' and j not in nodes) for t,j in via):
        return 'SOURCE_REFERENCE_MISSING'
    if len(src)!=1 or len(dst)!=1 or len(via)!=1 or via[0][0]!='node':
        return 'COMPLEX_MEMBER_SET_UNCHECKED'
    frm,to,n=src[0][1],dst[0][1],via[0][1]
    # This records incidence, not direction, applicable vehicle class, or permission.
    if not all(all_at[w,n] for w in (frm,to)):return 'VIA_NOT_ON_ELIGIBLE_SOURCE_EDGE'
    if any(kept_at[w,n]!=all_at[w,n] for w in (frm,to)):return 'PARTIAL_AT_VIA'
    return 'BOTH_WAYS_PRESENT_AT_VIA'

def xml_tags(e):
    lst=[(t.attrib['k'],t.attrib['v']) for t in e.findall('tag')]
    require(len(lst)==len(dict(lst)), 'duplicate OSM tag')
    return dict(lst)

def audit(raw,g,c):
    from osm_lab import ROADS
    require(b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(),'unexpected XML declaration')
    doc=ET.fromstring(raw)
    require(doc.tag=='osm' and doc.find('remark') is None,'incomplete OSM XML')
    nodes={int(n.get('id')) for n in doc.findall('node')}
    ways={int(w.get('id')):w for w in doc.findall('way')}
    require(len(ways)==len(doc.findall('way')) and len(nodes)==len(doc.findall('node')),'duplicate source object')
    src=g['report']['source']
    baseline={(w,i):(u,v) for w,i,u,v in src['retained_way_segment_node_ids']}
    rejects={(w,i):reason for w,i,reason in src['excluded_segments']}
    additions={(w,i):(u,v) for w,i,u,v,*_ in c['restored_source_incidence']}
    require(len(baseline)==len(src['retained_way_segment_node_ids']) and
            len(rejects)==len(src['excluded_segments']) and len(additions)==len(c['restored_source_incidence'])
            and not baseline.keys()&rejects.keys() and additions.keys()<=rejects.keys(),'invalid receipt incidence sets')
    retained=baseline|additions
    require(len(retained)==c['logical_edges'],'wrong candidate edge count')
    seen=set()
    all_at,kept_at=Counter(),Counter()
    way_counts=Counter()
    aggregate=defaultdict(Counter)
    way_rows=[]
    for w,e in ways.items():
        t=xml_tags(e)
        if t.get('highway') not in ROADS or t.get('area')=='yes':continue
        ids=[int(n.get('ref')) for n in e.findall('nd')]
        require(len(ids)>=2 and set(ids)<=nodes,'missing eligible way geometry')
        have=0
        for i,(a,b) in enumerate(zip(ids,ids[1:])):
            k=(w,i)
            seen.add(k)
            is_present=k in retained
            require(k in baseline or k in rejects,'OSM edge not accounted for')
            if is_present:
                require(sorted(retained[k])==sorted((a,b)),'receipt endpoint binding differs')
                have+=1
            for n in {a,b}:
                all_at[w,n]+=1
                if is_present:kept_at[w,n]+=1
        tags={k:v for k,v in t.items() if relevant(k)}
        for k,v in sorted(tags.items()):
            aggregate[k]['ways']+=1
            aggregate[k]['source_segments']+=len(ids)-1
            aggregate[k]['retained_segments']+=have
        way_counts['eligible_ways']+=1
        way_counts['ways_with_explicit_direction_or_circle']+=bool(
                    any(k.split(':')[0]=='oneway' for k in t) or t.get('junction') in {'roundabout','circular'})
        way_counts['ways_with_explicit_access_family']+=bool(
                    any(k.split(':')[0] in {'access','vehicle','motor_vehicle','motorcar'} for k in t))
        if set(tags)-{'highway'}:
            way_rows.append(dict(way=w,version=e.get('version'),source_segments=len(ids)-1,
                        retained_segments=have,tags=tags))
    require(seen==baseline.keys()|rejects.keys(),'candidate or exclusions not in eligible source')
    observed={}
    for r in doc.findall('relation'):
        tags=xml_tags(r)
        if not restriction(tags):continue
        rid=int(r.get('id'))
        require(rid not in observed,'duplicate restriction id')
        rr=[(m.get('role',''),m.get('type',''),int(m.attrib['ref'])) for m in r.findall('member')]
        observed[rid]=dict(relation=rid,version=r.get('version'),
          status=relation_status(rr,ways,nodes,all_at,kept_at),members=rr,
          tags={k:v for k,v in tags.items() if k in {'type','except'} or k.split(':')[0]=='restriction'})
    require(set(src['unencoded_restriction_ids'])==set(observed),'reference restriction set differs')
    return dict(
        release='NO_GO',native_transport='NOT_PROVEN_OR_ENCODED_BY_THIS_AUDIT',
        eligible_occurrences=len(seen),retained=len(retained),excluded=len(seen)-len(retained),
        source_way_counts=way_counts,tag_occurrence_counts=aggregate,
        source_restrictions=len(observed),by_relation_status=Counter(r['status'] for r in observed.values()),
        relation_rows=[observed[i] for i in sorted(observed)],tagged_way_rows=sorted(way_rows,key=lambda w:w['way']))

def load_pinned(path,pin):
    require(path is not None and path.is_file() and not path.is_symlink() and pinned(pin),'external file pin required')
    raw=path.read_bytes()
    require(digest(raw)==pin,'transport proof pin mismatch: '+path.name)
    return raw

def from_args(a,raw,inputs):
    require(a.out.name.endswith(SUFFIX) and a.out.is_dir() and not a.out.is_symlink(),
            'expected non-driveable CONFLUENCE package')
    require({p.name for p in a.out.iterdir()}=={CANDIDATE,REPORT},'unexpected candidate members')
    require(a.geometry_base is not None and a.geometry_base.is_dir() and not a.geometry_base.is_symlink(),
            'geometry base required')
    graw=load_pinned(a.geometry_base/'LAB_REVISION.json',a.geometry_receipt_sha256)
    craw=load_pinned(a.out/REPORT,a.confluence_receipt_sha256)
    binraw=load_pinned(a.out/CANDIDATE,a.confluence_sha256)
    g,c=json.loads(graw),json.loads(craw)
    require(g['schema']=='ncdr-region-geometry-v1' and c['schema']=='ncdr-confluence-local-metric-lab-v1'
            and g['inputs']==c['inputs']==inputs and c['geometry_receipt_sha256']==digest(graw)
            and c['geometry_sha256']==g['report']['artifact']['sha256'] and
            digest(binraw)==c['candidate_sha256'] and len(binraw)==c['candidate_bytes']
            and g['release']==c['release']=='NO_GO' and not c['navigation_ready'] and not c['native_route'],
            'mixed or promoted transport input')
    result=audit(raw,g,c)
    if not a.detail:
        del result['relation_rows'],result['tagged_way_rows']
    return dict(result,schema='ncdr-confluence-transport-obligations-v1',source_sha256=digest(raw),
                geometry_receipt_sha256=digest(graw),candidate_receipt_sha256=digest(craw),candidate_sha256=digest(binraw))
