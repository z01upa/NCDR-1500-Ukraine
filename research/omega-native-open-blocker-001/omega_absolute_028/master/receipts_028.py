"""Publish only aggregate receipts; raw resources and search records stay private."""
from factory_028 import *
import argparse
PROFILES=('pisochyn','kharkiv','dnipro','kryvyi-rih','union')
def load(p):return json.loads(Path(p).read_bytes())
def write(root,n,x):(root/n).write_text(json.dumps(x,sort_keys=True,ensure_ascii=False,indent=2)+'\n')
def reports(base,work,data,stage):
    h=[load(work/f'pass{i}.NON_DRIVABLE/clean.json') for i in (1,2)]
    check(h[0]['reports']==h[1]['reports'] and h[0]['twins']==h[1]['twins'],'nondeterministic historical builds')
    he={'scope':'two independent physical runs from qualified O27 H26 owner A vs B. Each generated both full MP0 layouts. Times exclude prior source import/owner-field generation.',
        'editions':h[0]['reports'],'comparison':h[0]['twins'],'clean_repeats':[]}
    for i,v in enumerate(h,1):
        he['clean_repeats'].append({'clean_run':i,'receipt_sha256':sh(work/f'pass{i}.NON_DRIVABLE/clean.json'),'step_metrics':v['timings'],'summed_elapsed_s':round(sum(p['elapsed_s'] for p in v['timings'].values()),3),'peak_process_rss_kib_linux':max(p['peak_process_rss_kib_linux'] for p in v['timings'].values()),'private_work_bytes':v['private_work_bytes']})
    write(stage,'H26-END-TO-END-028.json',he);rr={}
    for n in PROFILES:
        fresh=load(work/f'region-{n}.NON_DRIVABLE/master.json')
        for layout,v in fresh['clean_pair'].items():
            check(v['edition_sha256']==sh(data/f'seams/{n}-{layout}.NON_DRIVABLE.sqlite'),'independent regional A/B recompilation differs: '+n)
        fe=load(work/f'graphics-{n}.json');repeat=load(work/f'fea-repeat-{n}.json')
        check(fe['actual_fea_sha256']==repeat['fea_sha256'],'independent FEA build differs')
        x={'boundary_fields':fresh,'same_A_B_as_independent_first_builds':True,'separate_physical_FEA':fe,
           'same_FEA_sha256_as_second_clean_build':True,'second_FEA_build_s':repeat['elapsed_s'],'second_FEA_peak_kib':repeat['process_max_rss_kib'],
           'real_complete_MP0':False,'native_media':False,'authoritative_route_permissions':0}
        if n in ('dnipro','kryvyi-rih'):
            u={l:load(work/f'final-civic-{n}-{l}.json') for l in ('a','b')}
            check(u['a']['typed_s7_source_digest']==u['b']['typed_s7_source_digest'] and u['a']['incoming_physical_chain']['logical_membership_sha256']==u['b']['incoming_physical_chain']['logical_membership_sha256'],'dated city editions differ')
            x['complete_civic_search']=u
        rr[n]=x
    write(stage,'REGIONAL-COMPILATION-028.json',dict(scope='five overlapping windows; union is not an inter-city route; do not add city counts to union',source='Geofabrik 2026-12-19T21:20:56Z; OSM contributors, ODbL',regions=rr))
    roles=('MP0','RT','FEA','PDX','RD','CTY','RL','IOF','IL','CT','CL','ZONE.CFG');hist=set(he['editions']['a']['complete_lab_roles']);row={}
    for k in roles:
        if k=='MP0':why='Historical H26 real source and historical inert header/profile only; current full S4/S5 control contract unknown. Source geometry projections do not establish travel.'
        elif k=='FEA':why='H26 real roads and text in two levels, coarse styles held. Dated four-level geometry-only frames from real road cells, no dated label/style claim.'
        elif k=='PDX':why='No new proven context-dependent selectors and complete dated catalog dependencies.'
        elif k in ('IOF','IL'):why='No new full selection evidence for explicit/implicit intersections. No symmetry inferred.'
        elif k=='ZONE.CFG':why='Ten declarations do not prove remaining control fields, optionality or activation. No fabricated resource.'
        else:why='Authored H26 search. New Dnipro/Kryvyi Rih subsets use source administrative and explicit name cohorts, not H26 ordinals. S7-to-S5 is detached there.'
        row[k]={'historical_h26_complete_inert_LAB':k in hist,'native_Siemens_accepted':False,'dated_LAB_role_by_profile':{n:(k=='FEA' or n in ('dnipro','kryvyi-rih') and k in ROLES) for n in PROFILES},'scope_or_missing':why}
    write(stage,'FULL-CONTAINER-STATUS-028.json',dict(roles=row,historical_h26_count_out_of_12=len(hist),dated_counts_this_master_cohort={n:sum(v['dated_LAB_role_by_profile'][n] for v in row.values()) for n in PROFILES},native_accepted_out_of_12=0,scope='complete inert file framing for specified LAB subset, NOT production or OEM acceptance',TYP='companion outside twelve; no newly qualified integrated full TYP',s8=0,road_permissions=0))
    def witness(n):return {'path':'master/'+n,'sha256':sh(stage/n)}
    prev=base/P/'omega_absolute_027/master/MASTER-ACCEPTANCE-027.json';check(sh(prev)==PREVIOUS,'historical master changed')
    old=load(prev);matrix=base/old['historical_matrix_path'];check(sh(matrix)==old['historical_matrix_sha256'],'historic contract changed')
    hm=load(matrix);check(len(old['criteria'])==31 and sorted(q['former_gate'] for q in hm['historical_crosswalk'])==list(range(1,18)),'historical matrix mismatch')
    write(stage,'MASTER-ACCEPTANCE-028.json',dict(schema='o28/master-acceptance/1',baseline='9fdc216319a5741e6fb004ab11736f7c62364bac',prior_master_sha256=PREVIOUS,criteria=old['criteria'],crosswalk_17=hm['historical_crosswalk'],historical_scoped_passes=hm['limited_historical_passes'],
        levels={'physical_field_conformance':'historical H26 and five dated windows independently reopened','complete_containers':'8 / 12 historical held roles; see profile-specific evidence','native_OEM_acceptance':'0 newly accepted; BLOCKED_EXTERNAL'},
        new_evidence=[witness(k) for k in ('H26-END-TO-END-028.json','REGIONAL-COMPILATION-028.json','FULL-CONTAINER-STATUS-028.json','MASTER-FAULTS-028.json')],
        demos={'D1':'Independently read regenerated MP0 H26; no dated full MP0','D2':'real bounded host MP0/search/FEA reader, not W32A','D3':'KOSMICHNA RD 1106 -> 48 S7 -> one physical graphic label','D4':'H26 A/B x 2; five dated boundary-field A/B x 2; dated searches A/B','D5':'same diagnostic pixels in four historical renderings, five dated wire files compared to source','D6':'no traversability inferred from geometric projections; invented transition rejected','D7':'not run: no qualified OEM runtime/provider'},old_tests_recounted_as_new=False,new_native_gate_count=0,status='BLOCKER 001 / NO_GO',firmware_changed=False,acceptance_ISO=False,drivable=False))
    write(stage,'CRITICAL-PATH-028.json',dict(physical='NO_GO',independent_paths=[
       {'id':'oem','prerequisites':['board revision mapping and actual responder/normal reset or approved qualified bench','Siemens 2.12 SH4 Export SDK/BSP or qualified authorized lab equivalent'],'then':['two genuine matching sessions, native FILESYS/W32A handle, 64+6599 bytes and independent EOF/close/reopen/negative controls','original BeNeLux CDFS and Data Manager registration','genuine RouteCalculation and Atlas','stationary original media observations under existing protocol']},
       {'id':'dated-format','prerequisites':['complete dated page semantic/control fields without transplanting history','legitimate typed seams distinct from local geometry projections','remaining resource contracts incl ZONE and required companions'],'then':['independent complete dated file readers and two physical layouts','separate native author acceptance; no media or driving until original gates pass']}],release_authorized=False))
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for s in ('base','private_master','private_dated','public_master'):p.add_argument(s,type=Path)
    a=p.parse_args();reports(a.base,a.private_master,a.private_dated,a.public_master)
