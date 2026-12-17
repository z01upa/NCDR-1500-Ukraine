"""Attribute restriction gaps to source reduction and missing graph incidences.

The unreduced PBF comparison is provenance only. This does not promote any
outside/unfiltered feature, infer applicability, or encode traffic restrictions.
"""
from collections import Counter,defaultdict
from hashlib import file_digest,sha256
from pathlib import Path
from xml.etree import ElementTree as ET
import argparse,csv,json
import osmium

GEO='be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc'
COMBINED='782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'
SOURCE='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
NATIONAL='82c23adb881ae522359af9fc11a2b95077ab089dd1d156ee38bb9bf0833e8dad'
MISSING='35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19'
DETAIL='5347108a262919800d1240b420a21e492a2762d2460bb7bb88acec9db260d58c'
PLAN='842585d7cde328e1803c177a6602dfe78cd197e7415147ad9f77e028c614bd3f'
MP0='06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1'

def digest(p):
    with p.open('rb') as f:return file_digest(f,'sha256').hexdigest()

def require(ok,reason):
    if not ok:raise ValueError(reason)

TYPES={'n':'node','w':'way','r':'relation'}

def plan_effect(keys,low,high):
    if not keys:return 'NO_OMITTED_INCIDENCE'
    keys=set(keys)
    if keys<=low:return 'LOCAL_167_ONLY'
    if keys<=high:return 'HIGH_DEGREE_242_ONLY'
    if keys<=(low|high):return 'BOTH_REQUIRED'
    return 'OTHER_EXCLUSIONS_REMAIN'

def compare_record(frozen, reduced):
    if frozen is None:return 'NATIONAL_RECORD_NOT_FOUND'
    version,members,policy=frozen
    lr=tuple(map(tuple,reduced['members']))
    if version!=str(reduced['version']):return 'VERSION_DIFFERS'
    if policy!=reduced['tags']:return 'POLICY_TAGS_DIFFER'
    if members==lr:return 'EXACT'
    if Counter(members)>=Counter(lr):
        diff=Counter(members)-Counter(lr)
        return 'VIA_DROPPED_IN_DERIVATION' if any(m[0]=='via' for m in diff) else 'NON_VIA_MEMBER_DROPPED'
    return 'MEMBER_ORDER_OR_ID_DIFFERS'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('national','civil_xml','geometry_receipt','candidate_receipt','candidate_mp0',
              'crosswalk','missing_csv','local_plan'):p.add_argument(k,type=Path)
    p.add_argument('--detail',action='store_true')
    a=p.parse_args(argv)
    for path,pin in [(a.national,NATIONAL),(a.civil_xml,SOURCE),(a.geometry_receipt,GEO),
                     (a.candidate_receipt,COMBINED),(a.missing_csv,MISSING),(a.candidate_mp0,MP0),
                     (a.crosswalk,DETAIL),(a.local_plan,PLAN)]:
        require(digest(path)==pin,'reconcile input SHA-256 mismatch: '+path.name)
    g,c,cross,plan=[json.loads(x.read_bytes()) for x in (
                   a.geometry_receipt,a.candidate_receipt,a.crosswalk,a.local_plan)]
    require(c['candidate_sha256']==cross['candidate_sha256']==plan['candidate_sha256']==MP0 and
            cross['source_sha256']==SOURCE and cross['geometry_receipt_sha256']==GEO and
            cross['candidate_receipt_sha256']==COMBINED and c['geometry_receipt_sha256']==GEO
            and all(x['release']=='NO_GO' for x in (g,c,cross)),'mixed or promoted revision')
    want={r['relation']:r for r in cross['relation_rows'] if r['status']!='BOTH_WAYS_PRESENT_AT_VIA'}
    require(len(want)==158 and len(cross['relation_rows'])==1435,'incomplete review scope')
    frozen={}
    class Relations(osmium.SimpleHandler):
        def relation(self,r):
            if r.id not in want:return
            members=tuple((m.role,TYPES[m.type],m.ref) for m in r.members)
            policy={t.k:t.v for t in r.tags if t.k in {'type','except'} or t.k.split(':')[0]=='restriction'}
            require(r.id not in frozen,'duplicate national relation')
            frozen[r.id]=(str(r.version),members,policy)
    Relations().apply_file(str(a.national),locations=False)
    pkeys={tuple(q) for q in plan['conditional_source_keys']}
    with a.missing_csv.open(encoding='utf-8-sig',newline='') as f:
        exclusions={(int(r['way_id']),int(r['segment_index_0'])):(int(r['node_a']),int(r['node_b']),r['reason_code'])
                    for r in csv.DictReader(f)}
    require(len(exclusions)==437 and len(pkeys)==167 and pkeys<=exclusions.keys(),'incomplete missing set')
    high={k for k,v in exclusions.items() if v[2].endswith('degree_above_4')}
    require(len(high)==242 and not high&pkeys,'inconsistent hypotheses')
    omitted=defaultdict(set)
    for k,(x,y,_) in exclusions.items():
        omitted[k[0],x].add(k)
        omitted[k[0],y].add(k)
    root=ET.parse(a.civil_xml).getroot()
    local_nodes={int(x.get('id')) for x in root.findall('node')}
    local_ways={int(x.get('id')) for x in root.findall('way')}
    lookup={int(x.get('id')):x for x in root.findall('relation') if int(x.get('id')) in want}
    require(set(lookup)==set(want),'reduced restriction absent')
    located=[]
    for i,r in sorted(want.items()):
        x=lookup[i]
        members=[(m.get('role',''),m.get('type',''),int(m.get('ref'))) for m in x.findall('member')]
        require(members==list(map(tuple,r['members'])) and x.get('version')==r['version'],'unbound crosswalk row')
        policy={t.get('k'):t.get('v') for t in x.findall('tag')
                if t.get('k') in {'type','except'} or t.get('k').split(':')[0]=='restriction'}
        require(policy==r['tags'],'unbound restriction policy row')
        pr=compare_record(frozen.get(i),r)
        local_effect=None
        gaps=set()
        if r['status']=='PARTIAL_AT_VIA':
            via,=[j for role,t,j in members if (role,t)==('via','node')]
            touched={j for role,t,j in members if role in {'from','to'} and t=='way'}
            gaps=set().union(*(omitted[j,via] for j in touched))
            require(bool(gaps),'partial status lacks excluded edges')
            local_effect=plan_effect(gaps,pkeys,high)
        full=frozen.get(i,(None,(),None))[1]
        lost=[list(m) for m,n in (Counter(full)-Counter(members)).items() for _ in range(n)]
        located.append(dict(relation=i,version=r['version'],status=r['status'],origin=pr,
          lost_members_with_local_object=sum((t=='node' and j in local_nodes) or
              (t=='way' and j in local_ways) for _,t,j in lost),
          lost_members=len(lost),effect=local_effect,omitted_incidence=sorted(gaps)))
    summary=dict(release='NO_GO',candidate_sha256=MP0,source_sha256=SOURCE,national_pbf_sha256=NATIONAL,
                 status_origin=Counter(r['status']+'/'+r['origin'] for r in located),
                 partial_effect=Counter(r['effect'] for r in located if r['effect']),
                 missing_members=sum(r['lost_members'] for r in located),
                 missing_members_with_object_present_in_civil_xml=sum(r['lost_members_with_local_object'] for r in located),
                 partial_unique_missing_edges=len(set().union(*(set(r['omitted_incidence']) for r in located))),
                 checked_relations=len(located),routed_or_encoded=0,
                 interpretation='Provenance and topology counterfactual only; no member reintroduced or movement evaluated.')
    if a.detail:summary['rows']=located
    print(json.dumps(summary,indent=2,sort_keys=True))
if __name__=='__main__':main()
