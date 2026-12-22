"""Collate independent, explicitly scoped laboratory evidence; inherited criteria are not upgraded."""
import argparse,hashlib,json
from pathlib import Path
ST='research/omega-native-open-blocker-001'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_bytes())
def put(out,key,v): (out/key).write_text(json.dumps(v,indent=2,sort_keys=True,ensure_ascii=False)+'\n')
def compile_result(repo,lanes,private,master):
    repo,lanes,private,master=map(Path,(repo,lanes,private,master));b=repo/ST/'omega_absolute_029/master'
    old=read(b/'MASTER-ACCEPTANCE-029.json');mx=read(b/'FULL-RESOURCE-MATRIX-029.json')
    assert len(old['criteria'])==31 and len(old['crosswalk_17'])==17
    reg=read(master/'REGRESSION-031.json');z=read(master/'CHATGPT-CONTROLS-031.json')
    cases=[(p.name,read(p)) for p in sorted(private.glob('*.verify.json')) if p.stat().st_size]
    aggregates={};freshmatrix={}
    for n,report in cases:
        if report.get('native') or report.get('fresh_complete_mp0') or report['independent_typed_control']['complete_mp0']:raise ValueError('invalid acceptance promotion')
        key=report['profile'];aggregates.setdefault(key,{})[report['layout']]=report
    hfin=private/'H26-combined.json'
    strict_receipt=(read(hfin) if hfin.is_file() and hfin.stat().st_size else {})
    for key,v in mx['profiles'].items():
        freshmatrix[key]={'baseline_complete_of_12':v['complete_of_12'],'native_accepted':0,'roles':{}}
        for role,row in v['roles'].items():
            freshmatrix[key]['roles'][role]={s:row.get(s) for s in ('FIELD_CONFIRMED','SECTION_CONFIRMED','COMPLETE_LAB_CONTAINER','NATIVE_ACCEPTANCE')}
            freshmatrix[key]['roles'][role].update(cross_resource_O29=row.get('CROSS_RESOURCE_CONFORMANCE'),cross_resource_O31=(
                'strict H26 two actual physical bundles A/B; same logical digest; regression, not new discovery' if key=='historical-h26' and strict_receipt and role in strict_receipt['a']['complete_roles'] else
                'named wire cohorts, actual qualified dated editions '+','.join(sorted(aggregates[key])) if key in aggregates and role in ('CT','CL','CTY','RT','RL','RD','FEA') else
                'partial physical fields only; not MP0' if key in aggregates and role=='MP0' else
                'see independent H26 checks and owned resource receipts; no promotion'))
    matching={}
    for k,ed in aggregates.items():
        if set(ed)=={'a','b'}:
            a,b_=ed['a'],ed['b']
            for sub,key in [('independent_wire_civic_FEA','logical_sha256'),('independent_civic','logical_binding_digest'),('independent_typed_control','logical_digest')]:
                if a[sub][key]!=b_[sub][key]:raise ValueError('logical editions differ: '+k+' '+sub)
            if a['partial_sha256']==b_['partial_sha256']:raise ValueError('identical physical generations')
            matching[k]={'actual_typed_file_hash_differs':True,'cross_wire_logical_digest_equal':True}
    h26={p.stem:read(p) for p in sorted(private.glob('h26-*.partial.json')) if p.stat().st_size}
    for sample,data in h26.items():
        if sample.endswith('-1.partial'):
            second=h26.get(sample[:-len('-1.partial')]+'-2.partial')
            if second and data!=second:raise ValueError('H26 partial twin difference')
    joint={p.stem:read(p) for p in sorted(private.glob('h26-*.joint.json')) if p.stat().st_size}
    stages={}
    for kind in ('typed','frame','independent-typed','independent-frame','masked-fields'):
        stages[kind]={p.stem:read(p) for p in sorted(private.glob('*.'+kind+'.json')) if p.stat().st_size}
    hfin=private/'H26-combined.json'
    put(master,'REAL-ARTIFACT-ACCEPTANCE-031.json',{'prior_campaign_final_commit':'not located; auxiliary archives do not prove an O30 release','verified_base':'98c33386086fafbd158c8c2d2dda1a0b578ab7c6','dated_partial_stages_not_full_joins':stages,'dated_independent_checks':aggregates,'actual_H26_source_subsets':h26,'actual_H26_joint_S4_S5_metric':joint,'joint_S4_qualification':'CANDIDATE ONLY: agreement of derived sparse fields cannot prove the degree/identity/placement of an actual S4 head. Independently observed same-edition S4 is required. No S4 generation or complete S4 claimed here.','strict_H26_O29_rerun':read(hfin) if hfin.exists() and hfin.stat().st_size else None,'warning':'H26 source-profile experiments are not a replacement for strict H26 MP0. Owned H26 source/physical twins audited by coordinator.','chatgpt_archives':z['archive_count'],'non_drivable':True})
    field_replays={'pisochyn':read(master/'REGIONAL-NEW-FIELDS-031.json')} if (master/'REGIONAL-NEW-FIELDS-031.json').is_file() else {}
    for k,x in stages['masked-fields'].items():field_replays[x['profile']]=x
    put(master,'ALL-REGIONAL-FIELD-REPLAYS-031.json',{'status':'LAB / NON_DRIVABLE','scope':'canonical dated O29 source checksums; O31 new partial fields only; each listed profile has two distinct physical layouts and two separately produced files per layout; no complete MP0 or physical route','profiles':field_replays})
    short={}
    for profile in sorted(mx['profiles']):
        if profile=='historical-h26':
            short[profile]={'complete_LAB_of_12':mx['profiles'][profile]['complete_of_12'],'current_actual_layouts':sorted(strict_receipt),'strict_current':strict_receipt.get('a',{}).get('counts',{}),'native_of_12':0}
            continue
        a=aggregates.get(profile,{}).get('a',{});rd=a.get('independent_civic',{});wg=a.get('independent_wire_civic_FEA',{});gr=a.get('independent_FEA',{})
        f=field_replays.get(profile,{}).get('layouts',{}).get('a',{})
        if 'decoded'in f:f=f['decoded']
        rr=f.get('counts',{})
        short[profile]={'complete_LAB_of_12_from_conservative_matrix':mx['profiles'][profile]['complete_of_12'],'current_cross_resource_layouts':sorted(aggregates.get(profile,{})),'current_new_fields_layouts':sorted(field_replays.get(profile,{}).get('layouts',{})),'cross_wire_logical_equivalence_verified':matching.get(profile,{}).get('cross_wire_logical_digest_equal',False),'RD_streets':rd.get('rd'),'logical_named':wg.get('distinct_logical_named_rows'),'wire_named_S7_with_physical_copies':wg.get('physical_named_rows'),'named_rows_with_ambiguous_FEA_stroke':wg.get('named_rows_without_unique_graphic_record'),'FEA_level0_records':(gr.get('level_counts') or [None])[0],'S5_sparse_physical':rr.get('S5'),'S10_empty_terminal_directories':rr.get('parcels'),'direct_physical_metric_in_verified_range':rr.get('metric_qualified'),'direct_physical_metric_withheld':rr.get('metric_held'),'new_S4_physical_heads':0,'complete_dated_MP0':False,'native_of_12':0}
    put(master,'REGIONAL-INTEGRATION-SUMMARY-031.json',{'profiles':short,'do_not_sum_overlapping_regions':True,'limits':'All partial records are non-drivable; exact physical cohorts and logical cohorts are not interchangeable. Baseline full dated search/FEA roles remain seven, H26 eight; NONE native. Fine FEA only; no native display or new road permissions.'})
    report=['# Фактичне приймання: джерело, фізичні поля та графічний споживач','','**LAB / NON_DRIVABLE. Штатно прийнято 0/12.** Рядки нижче відображають лише поточні фізичні перечитування. Профілі перекриваються, тому їх не підсумовують.','','| Профіль | Нові поля A/B | Наскрізний readback | Часткові S5 | Метричні слова в межах | Метричні слова утримані | Іменовані логічні відрізки | Фізичні S7 із копіями | RD | FEA, рівень 0 |','|---|---|---|---:|---:|---:|---:|---:|---:|---:|']
    for k,t in short.items():
        if k=='historical-h26':continue
        row=[k,','.join(t['current_new_fields_layouts']),','.join(t['current_cross_resource_layouts'])]+[t[c] for c in ('S5_sparse_physical','direct_physical_metric_in_verified_range','direct_physical_metric_withheld','logical_named','wire_named_S7_with_physical_copies','RD_streets','FEA_level0_records')]
        report.append('| '+' | '.join('не завершено' if v is None or v=='' else str(v) for v in row)+' |')
    report+=['','У кожному прийнятому з’єднанні вулицю підтверджують вихідний way та типізовані кінці, видання і фізичний слот. Сам збіг форми FEA не ідентифікує вулицю. Поля S5 відокремлені від нерозв’язаних бітів; у кожній новій прямолінійній парселі перечитано двобайтове завершення таблиці S10. Приклади з іншим діалектом, ламаними й неповністю підтвердженою S4 не просуваються.','','Суворий H26: повторено повне фізичне читання старих восьми LAB-ролей у двох редакціях. Цей контроль не є новим відкриттям формату. Окремий H26-дослід трьох парсел отриманий з вихідної H26-геометрії; його не змішують із суворим MP0.','','Квитанції: [фізичні поля](ALL-REGIONAL-FIELD-REPLAYS-031.json), [фактичні з’єднання](REAL-ARTIFACT-ACCEPTANCE-031.json), [матриця ресурсів](CROSS-RESOURCE-CONFORMANCE-031.json), [нейтральний географічний профіль](CORRIDOR-COVERAGE-031.json), [прямий контроль походження](CORRIDOR-PROVENANCE-031.json).']
    (master/'ACTUAL-JOINS-031.uk.md').write_text('\n'.join(report)+'\n')
    put(master,'CROSS-RESOURCE-CONFORMANCE-031.json',{'profiles':freshmatrix,'edition_equivalence':matching,'TYP':'separate from 12; inherited empty-suffix scope only. No new font coverage','native_accepted':0,'withheld':['dated MP0','native S8','cross-parcel travel permission','PDX/IOF/IL real selection','ZONE.CFG']})
    props=[
        ('S4', 'one local source arm vs actual physical head degree','HELD','s4/S4-RESIDUAL-BLOCKERS-031.json','One local source arm does not prove one physical S4 arm (27 counterexamples in two original editions). Matching candidate files do not qualify S4. Require same-edition, actually observed and independently bound physical head; no dated emission on degree alone.'),
        ('S4','original typed incidence exception cohorts','HELD','s4/S4-INDIVIDUAL-EXCEPTIONS-27-031.json','All 27 individually inspected over eight original editions; 27/72/52 physical cohorts and 114 H26 candidates have no shared E5 center across these sets. A center alone would not establish typed identity. No generation by inference.'),
        ('S4','multi-arm ordering','HELD','s4/S4-COUNTEREXAMPLES-031.json','cyclic angular or physical index fit alone not generative'),
        ('S5/S10','typed bits and LAB direct-only empty terminal','SCOPED_FIELD_COMPONENT','s5/S5-GENERATIVE-FIELDS-031.json','no complete six-byte prefix, no permission, no general shaped writer'),
        ('S5/S10','actual typed and direct-only 031 fields on full Pisochyn A/B repeated','SCOPED_FIELD_COMPONENT','master/REGIONAL-NEW-FIELDS-031.json','two physical repeats per layout; still NO S4 output, NO 6-byte S5 prefix and NO driving permission'),
        ('S5','opaque bytes vs geometry','HELD','s5/S5-HOLDOUT-031.json','paired contexts are not universal generators'),
        ('SOURCE','profile selection heuristic and exact closed corridor PBF','NEUTRAL_COVERAGE_ONLY','master/CORRIDOR-COVERAGE-031.json','not a road route or a native map; mathematical components do not prove passage'),
        ('S10','shaped-metric model','HELD','metric/S10-RESIDUAL-25-031.json','descriptive error pattern does not fix metric'),
        ('S5','direct metric','SCOPED_FIELD_COMPONENT','metric/H26-DIRECT-FIELD-READBACK-031.json','only evidenced numeric domain; zero endpoints remain held'),
        ('PDX','explicit secondary directory over known source-selected groups','SCOPED_FIELD_COMPONENT','master/PDX-FIELD-INTEGRATION-031.json','no automatic POI choice/entry/access'),
        ('IOF/IL','conditional physical owner/framing','SCOPED_FIELD_COMPONENT','resource/IOF-IL-DIFFERENTIAL-031.json','no automatic directed crossing selection'),
        ('ZONE.CFG','ordinary declarations','HELD','resource/ZONE-METADATA-CONTRACT-031.json','no complete author resource; no investigation of protection'),
        ('PDX','infer PDX choice from one RD city','HELD','resource/PDX-PHYSICAL-OWNER-HOLDOUT-031.json','predicted city exposed many counterexamples in original physical cohorts'),
        ('S4','candidate supplemental-arm shapes','HELD','s4/S4-NEIGHBOR-SHAPE-WITNESSES-031.json','matching a neighbor geometry is not a typed physical transition; 27-case cohort does not supply generator for dated S4'),
        ('S4','27 singleton incidence anomalies','HELD','s5/S4-S5-INDEPENDENT-27-031.json','registered surplus arms are not new permissions; do not infer a missing or dangling logical graph'),
        ('OEM','native session','BLOCKED_EXTERNAL','oem/NATIVE-SESSION-RECEIPTS-031.json','no native W32A, CDFS, Data Manager, Atlas or route')]
    registry=[]
    for role,field,state,rel,limit in props:
        path=lanes/rel
        registry.append({'resource':role,'field':field,'gate':state if path.is_file() else 'NO_EVIDENCE_IN_RUN','evidence':rel,'sha256':digest(path) if path.is_file() else None,'scope_limit':limit,'native':False})
    put(master,'MASTER-FORMAT-REGISTRY-031.json',{'policy':'scoped LAB fields only. Correlation cannot enable production. No default unknown bytes. Inspect linked exact receipt and code before emitting.','records':registry})
    relevant=[p for p in master.glob('*.json') if p.name!='MASTER-ACCEPTANCE-031.json']
    put(master,'MASTER-ACCEPTANCE-031.json',{'campaign':'OMEGA 031 / MAP FACTORY v2.6 LAB','baseline':'98c33386086fafbd158c8c2d2dda1a0b578ab7c6','status':'BLOCKER 001 / NO_GO','criteria':old['criteria'],'crosswalk_17':old['crosswalk_17'],'prior_matrix_sha256':digest(b/'MASTER-ACCEPTANCE-029.json'),'native_promotions':0,'physical_acceptance':False,'W32A':False,'Data_Manager':False,'RouteCalculation':False,'Atlas':False,'new_complete_dated_MP0':False,'real_S8':0,'new_native_permissions':0,'public_receipts_sha256':{p.name:digest(p) for p in relevant},'new_evidence_does_not_change_old_native_criteria':True})
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(s) for s in ('repo','lanes','private','master')];compile_result(**vars(p.parse_args()))
