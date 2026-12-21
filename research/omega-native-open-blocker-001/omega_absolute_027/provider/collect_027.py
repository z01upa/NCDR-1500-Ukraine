"""Qualify producer receipts and cross-links before admitting actual offline members."""
import hashlib
import json
from pathlib import Path
from regional_session_027 import check,is_sha,sha

NAMES={'S0.body':'MP0.S0','S4.body':'MP0.S4','S5.body':'MP0.S5','slots.sqlite':'MP0.SLOTS',
       'CT.fragment':'CIVIC.CT','CL.fragment':'CIVIC.CL','RT.fragment':'CIVIC.RT','RL.fragment':'CIVIC.RL',
       'civic.sqlite':'CIVIC.INDEX','S7.fields':'S7.FIELDS','S7.catalog.json':'S7.CATALOG'}
def receipt(p,expected):
    p=Path(p)
    check(not p.is_symlink() and p.is_file() and p.stat().st_size<=4<<20,'not a bounded manifest')
    raw=p.read_bytes();check(is_sha(expected) and sha(raw)==expected,'producer manifest pin mismatch: '+p.name)
    return json.loads(raw), (p,len(raw),expected)
def records(folder,artifacts,want):
    check(set(artifacts)==set(want),'unexpected component information')
    out={}
    for name in sorted(want):
        item=artifacts[name];p=Path(folder)/name
        if type(item) is str:n=p.stat().st_size;h=item
        else:n=item['bytes'];h=item['sha256']
        check(type(n) is int and n>=0 and is_sha(h),'bad component size/digest')
        out[NAMES[name]]=(p,n,h)
    return out
def collect(mp0,civic,s7,view_receipt,view_index,cells,expected):
    """S7 and civic are optional together. View cells are physically layout-independent.
    Returns (profile,geometry_sha256,layout,members) for pack. Receipts must be independently pinned.
    """
    check((civic is None)==(s7 is None),'partial civic binding')
    need={'mp0','view'}|({'civic','s7'} if civic is not None else set())
    check(set(expected)==need,'explicit pins for each and only supplied producer required')
    mp0=Path(mp0);m,mi=receipt(mp0/'BUILD.json',expected['mp0'])
    v,vi=receipt(view_receipt,expected['view'])
    check(m['schema']=='omega027/physical-fields/1' and m['native_permissions']==0 and m['mp0_emitted'] is False and m['drivable'] is False,'unknown MP0 envelope or unsupported promotion')
    geo=m['geometry_sha256']; layout=m['layout'].upper();profile=m['profile']
    check(is_sha(geo) and layout in ('A','B') and geo==v['geometry_sha256'] and profile==v['profile'],'MP0/graphics lineage differs')
    check(v['schema']=='o27/viewport-receipt/v1' and v['native_atlas'] is False and v['road_permissions']==0,'unknown viewer or unsupported native claim')
    members=records(mp0,m['artifacts'],['S0.body','S4.body','S5.body','slots.sqlite'])
    members['MP0.BUILD']=mi;members['FEA.EDITION']=vi
    check(set(v['members'])=={'FEA.CELLS','FEA.VIEW'},'unexpected viewport inventory')
    for k,p in [('FEA.CELLS',cells),('FEA.VIEW',view_index)]:
        row=v['members'][k];members[k]=(Path(p),row['bytes'],row['sha256'])
    if civic is not None:
        civic,s7=Path(civic),Path(s7)
        c,ci=receipt(civic/'MANIFEST.json',expected['civic'])
        s,si=receipt(s7/'S7-EDITION.json',expected['s7'])
        check(c['schema']=='omega026-civic-wire/1' and s['schema']=='omega027-search-s7/1','unqualified civic/S7 schema')
        check(c['layout'].upper()==s['layout'].upper()==layout,'mixed civic/physical layout')
        check(s['geometry_sha256']==geo and c['archive_sha256']==s['historic_archive_sha256'],'mixed source generation')
        check((s['mp0_manifest_sha256'],s['civic_manifest_sha256'])==(expected['mp0'],expected['civic']),'S7 linked to different physical bytes')
        check(s['real_s8']==c['real_s8']==0 and c['native'] is False and s['oem_verified'] is False and s['route_target'] is False,'unqualified address promotion')
        members.update(records(civic,c['file_sha256'],['CT.fragment','CL.fragment','RT.fragment','RL.fragment','civic.sqlite']))
        members.update(records(s7,s['artifacts'],['S7.fields','S7.catalog.json']))
        members.update({'CIVIC.EDITION':ci,'S7.EDITION':si})
    return profile,geo,layout,members

def _extended(cohort,extra):
    profile,geo,layout,members=cohort
    check(not(set(members)&set(extra)),'duplicate subscriber role')
    return profile,geo,layout,{**members,**extra}
def collect_replica(cohort,replica_dir,expected_build_pin):
    """Admit sparse relocated copies linked to the exact owner table, not navigable seams."""
    profile,geo,layout,members=cohort;d=Path(replica_dir)
    r,meta=receipt(d/'BUILD.json',expected_build_pin)
    check(r['schema']=='omega027/replica-fields/1' and r['status']=='LAB_NON_DRIVABLE_NO_OEM_SEAM' and r['drivable'] is False,'invalid replica scope')
    check((r['profile'],r['geometry_sha256'],r['layout'].upper(),r['owner_build_sha256'])==(profile,geo,layout,members['MP0.BUILD'][2]),'foreign replica layout/owner')
    p=d/'replicas.sqlite';h=r['replicas_sha256'];check(is_sha(h),'bad replica digest')
    return _extended(cohort,{'MP0.COPIES':(p,p.stat().st_size,h),'MP0.COPY_EDITION':meta})
def collect_policy(cohort,policy_receipt,content_dir,expected_policy_receipt_pin,ledger=None):
    """Bind source policy to the original SOURCE hash and LOGICAL geometry, not the DB-container hash."""
    profile,geo,layout,members=cohort;d=Path(content_dir)
    r,meta=receipt(policy_receipt,expected_policy_receipt_pin)
    m,_=receipt(members['MP0.BUILD'][0],members['MP0.BUILD'][2])
    check(r['schema']=='omega026/joint-source-machine/1' and r['native_encoding'] is False and r['road_permissions']==0,'unqualified source policy')
    check((r['profile'],r['geometry_sha256'],r['source_sha256'])==(profile,m['logical_geometry_sha256'],m['source_sha256']),'foreign semantic generation')
    extra={'NAV.EDITION':meta}
    for key,field,role in [('NAV.POLICY','machine_sha256','logical_policy'),('NAV.TOPOLOGY','topology_sha256','typed_topology')]:
        h=r[field];check(is_sha(h) and h==r['stored_components'][role]['sha256'],'semantic content pin mismatch')
        p=d/h;extra[key]=(p,p.stat().st_size,h)
    if ledger is not None:
        p=Path(ledger);h=r['ledger_sha256'];check(is_sha(h),'invalid ledger digest')
        extra['NAV.LEDGER']=(p,p.stat().st_size,h)
    return _extended(cohort,extra)
