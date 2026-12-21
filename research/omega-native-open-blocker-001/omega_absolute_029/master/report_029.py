"""Summarize actual private O29 end-to-end receipts. Previous evidence is explicitly labeled.
No cross-profile summation and no LAB promotion of native GATEs."""
import argparse,json,hashlib
from pathlib import Path
from factory_029 import ROOT,pin,need
NAMES=['MP0','RT','FEA','PDX','RD','CTY','RL','IOF','IL','CT','CL','ZONE.CFG']
NUM=['pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows']
def load(p):return json.loads(Path(p).read_bytes())
def emit(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
def report(repo,lanes,private):
    repo,lanes,private=map(Path,(repo,lanes,private));out=lanes/'master';prev=repo/ROOT/'omega_absolute_028/master';old=load(prev/'MASTER-ACCEPTANCE-028.json');prior=load(prev/'FULL-CONTAINER-STATUS-028.json')
    h=load(out/'H26-CONVERGENCE-029.json');rs={'historical-h26':{'layouts':h['verified'],'fresh_byte_equivalent_repeats':True,'logical_equivalent':h['logical_model_equal'],'benchmarks':h['perf']}}
    topology={'historical-h26':load(private/'top-history.json'),'historical_h26_neutral_geometry_control':load(private/'top-h26-source.json')}
    for profile in NUM:
        runs={};perf={};r={};ident=True;valid=0
        for l in 'ab':
            for i in (1,2):
                stem=f'dated{i}-{profile}-{l}';f=private/(stem+'.json');p=private/(stem+'.perf')
                if not p.is_file():continue
                m=load(f);v=load(p);r[i,l]=m
                if i==1:runs[l]=m
                pack=private/(stem+'.NON_DRIVABLE')
                need(m['native']==m['real_s8']==m['route_permissions']==0 and not m['release'],'false claim in dated run')
                v['output_bytes']=sum(z.stat().st_size for z in pack.rglob('*') if z.is_file());perf[f'{i}-{l}']=v;valid+=1
            if (1,l) in r and (2,l) in r:
                one=private/(f'dated1-{profile}-{l}.NON_DRIVABLE');two=private/(f'dated2-{profile}-{l}.NON_DRIVABLE')
                both=sorted(str(p.relative_to(one)) for p in one.rglob('*') if p.is_file())
                need(both==sorted(str(p.relative_to(two)) for p in two.rglob('*') if p.is_file()) and all(pin(one/p)==pin(two/p) for p in both),'clean copies do not match')
                ident &= r[1,l]==r[2,l]
        eq=None
        if set(runs)==set('ab'):
            eq=all(runs['a']['relocation'][k]==runs['b']['relocation'][k] for k in ['roads','source_named_edges','physical_s7','physical_s7_reciprocal_copies','logical_sha256','cities']) and runs['a']['coarse']==runs['b']['coarse']
            need(eq and runs['a']['edition']!=runs['b']['edition'],'dated layout parity')
        rs[profile]={'layouts':runs,'fresh_complete_runs':valid,'fresh_byte_equivalent_repeats':bool(ident) if valid==4 else None,'logical_equivalent':eq,'benchmarks':perf}
        rekeys=private/(profile+'-rekeys.json')
        if rekeys.exists():rs[profile]['actual_layout_remapping']=load(rekeys)
        if valid==4:
            others={}
            for l in 'ab':
                a=private/(f'dated1-{profile}-{l}.NON_DRIVABLE')/'search-relocation.NON_DRIVABLE';b=lanes/'provider'/'.private'/(f'rebound-{profile}-{l}.NON_DRIVABLE')
                if b.is_dir():
                    need((a/'S7.spans').read_bytes()==(b/'S7.fragment').read_bytes() and load(a/'DIRECTORY.json')==load(b/'S7-spans.json'),'divergent independent relocated S7 compiler')
                    others[l]={'wire_bytes':(a/'S7.spans').stat().st_size,'physical_S7_sha256':pin(a/'S7.spans'),'equal_directory':True}
            rs[profile]['differential_vs_separate_provider_compiler']=others
        t=private/('top-'+profile+'.json')
        if t.exists() and t.stat().st_size:topology[profile]=load(t)
    hydrated={}
    for profile in NUM:
        pair={}
        for l in 'ab':
            stem='labeled-'+profile+'-'+l;two='labeled-repeat-'+profile+'-'+l
            if not (private/(two+'.perf')).is_file():continue
            a=load(private/(stem+'.json'));b=load(private/(two+'.json'))
            need(a==b and a['source_master_pin']==rs[profile]['layouts'][l]['edition'],'labeled cohort lineage or rerun mismatch')
            r0=private/(stem+'.NON_DRIVABLE');r1=private/(two+'.NON_DRIVABLE')
            need(all(pin(r0/n)==pin(r1/n) for n in ('DATA.PACK','INDEX.JSON','OFFLINE-EDITION.json')),'physically different labeled repeat')
            pair[l]=dict(output=a,repeat=load(private/(two+'.perf')),byte_identical_repeat=True)
        if len(pair)==2:
            need(pair['a']['output']['logical_labels_sha256']==pair['b']['output']['logical_labels_sha256'] and pair['a']['output']['final_pack_pin']!=pair['b']['output']['final_pack_pin'],'upper graphics edition twins')
        hydrated[profile]=pair
    emit(out/'LABELED-PHYSICAL-SESSIONS-029.json',{'scope':'Second-stage real LAB packages; no extra resource role. Each new type195 literal read directly against CT→RD→relocated S7→S5→typed S0/S2 and actual FEA geometry. Independent reader queried every admitted street; no SQLite in final runtime package. First packed and verified candidate compared with second whole label compile+admission using second pass master input.','profiles':hydrated,'example':load(private/'lookup-labeled.json') if (private/'lookup-labeled.json').exists() else None})
    emit(out/'TOPOLOGY-ACCEPTANCE-029.json',{'scope':'typed vertex graph, not directional access, road permissions, or stock seam traversal','profiles':topology,'new_native_permissions':0,'new_native_transitions':0})
    matrix={}
    for p,prof in rs.items():
        hist=p=='historical-h26';fresh=bool(prof['layouts']);reports=prof['layouts'];key='union' if p=='multiregion-windows' else p;row={}
        for role in NAMES+['TYP']:
            if role=='TYP':prior_ok=False
            elif hist:prior_ok=prior['roles'][role]['historical_h26_complete_inert_LAB']
            else:prior_ok=prior['roles'][role]['dated_LAB_role_by_profile'][key]
            if hist:freshok=role in reports['a']['complete_roles'] or role=='TYP'
            elif fresh:freshok=role in next(iter(reports.values()))['ordinary_full_roles'] or role=='TYP'
            else:freshok=False
            if role in ('PDX','IOF','IL','ZONE.CFG'):
                reason={'PDX':'Physical placement, category and explicit context selector evidence incomplete; candidate is not an authored PDX.',
                        'IOF':'Directional named-owner → explicit chosen physical intersection has no certified H26/dated source registry.',
                        'IL':'No source rule distinguishing implicit/explicit, one-way owner and chosen physical head; incidence alone is insufficient.',
                        'ZONE.CFG':'Independent specification of unresolved required ordinary fields and complete dependencies absent; not treated as optional.'}[role]
            elif role=='MP0' and not hist:reason='Partial typed S0/S2, S5 endpoint/metric/locality fields and relocated S7; new S4 and full S5 prefix/semantics unqualified.'
            elif role=='TYP':reason='One empty literal suffix, bound to matching RD/RL only; outside nominal twelve, no native alphabet claim.'
            elif role=='FEA':reason='Native presentation not demonstrated. New 1:200000 is a constrained LAB layer; type195 literals anchored to named typed spans, not an OEM style/glyph assertion.'
            else:reason='LAB named-search domain; absence of vehicle-access/stopping evidence forbids S8/route destination.'
            row[role]=dict(FIELD_CONFIRMED=True if freshok or prior_ok or role=='MP0' else None,
                           SECTION_CONFIRMED=True if freshok or prior_ok else None,
                           COMPLETE_LAB_CONTAINER=bool(freshok or prior_ok),
                           CROSS_RESOURCE_CONFORMANCE=('fresh bounded cohort' if freshok else ('historical scoped' if prior_ok else 'not admitted')),
                           NATIVE_ACCEPTANCE=False,new_master_verified=freshok,
                           baseline_complete=prior_ok,scope_or_blocker=reason)
        matrix[p]={'roles':row,'complete_of_12':sum(row[k]['COMPLETE_LAB_CONTAINER'] for k in NAMES),'cross_resource_fresh_of_12':sum(row[k]['new_master_verified'] for k in NAMES),'native_of_12':0}
    emit(out/'FULL-RESOURCE-MATRIX-029.json',{'denominator':NAMES,'companion':'TYP excluded','field_unknown_value':'null = no positive assessment for this exact cohort, not a universal absence of known fields','profiles':matrix})
    # Preserve exact criterion text/status and 17 gates; only add this run's bounded evidence.
    criteria={}
    for k,v in old['criteria'].items():criteria[k]={**v,'previous':v['current'],'current':v['current'],'new_native_promotion':False}
    need(len(criteria)==31 and len(old['crosswalk_17'])==17,'baseline acceptance inventory differs')
    emit(out/'REGIONAL-BENCHMARKS-029.json',{'definition':'elapsed wall time and Linux child peak RSS KiB per master compile/readback (upstream source extraction/build costs excluded). Outputs include private diagnostic sidecars; no original media. Repeated from identical pinned source inputs; evidence classified by stage.','profiles':rs})
    stages={'DEMO1':'H26 eight full LAB roles + companion literal TYP; remaining four held.',
            'DEMO2':'Dated ordinary fields are not complete dated MP0. No new whole dated MP0.',
            'DEMO3':'Independent graph counterfactual; all collapsed edges retained in logical input; none emitted as a fabricated nonzero road.',
            'DEMO4':'Fresh accepted cities/layouts only in REGIONAL-BENCHMARKS-029.json; a street result does not prove S8.',
            'DEMO5':'No admitted new real PDX, IOF or IL container; no native result.',
            'DEMO6':'Actual new physical FEA supports a source-qualified 1:200000 LAB layer and separately hydrated type195 street literals in LABELED-PHYSICAL-SESSIONS-029.json; not Atlas.',
            'DEMO7':'Distinct pack bytes vs same source/physical semantics; consult per-profile A/B/rerun fields, not compression alone.',
            'DEMO8':'BLOCKED_EXTERNAL. No qualified OEM hardware/SDK or native reading/presentation.'}
    evidence={f:pin(out/f) for f in ['H26-CONVERGENCE-029.json','INDEPENDENT-NEGATIVES-029.json','DATED-NEGATIVES-029.json','TOPOLOGY-ACCEPTANCE-029.json','FULL-RESOURCE-MATRIX-029.json','REGIONAL-BENCHMARKS-029.json','LABELED-PHYSICAL-SESSIONS-029.json']}
    emit(out/'MASTER-ACCEPTANCE-029.json',dict(schema='omega029/acceptance/1',baseline='29b423d5a8b19c26f1e965c06665a74b7aad80c8',prior_master_sha256=pin(prev/'MASTER-ACCEPTANCE-028.json'),status='BLOCKER 001 / NO_GO',criteria=criteria,crosswalk_17=old['crosswalk_17'],new_native_gates=0,old_tests_counted_as_new=False,real_S8=0,demonstrations=stages,evidence_sha256=evidence,W32A=False,Data_Manager=False,RouteCalculation=False,Atlas=False,physical_acceptance=False,iso_created=False,firmware_modified=False))
    emit(out/'CRITICAL-PATH-029.json',{'status':'BLOCKER 001 / NO_GO','independent_paths':[
        {'lane':'dated MP0','remaining':['Prove full S4 incidence layout and first six S5 bytes for novel geometry, independently of historical masks.','Type-correct representation of E5-collapsed segments without topology loss or invented motion permissions.','Resolve reciprocal crossings on actual consumer semantics, including non-witnessed historical pairs.']},
        {'lane':'missing resource roles','remaining':['Reviewed category/context and placement evidence for PDX.','Selected directed owners/targets and physical head mapping for IOF/IL.','Complete ordinary ZONE.CFG structure and resource dependencies.','Separate vehicle access, stopping, edge position/side and OEM coding before S8.']},
        {'lane':'stock acceptance','remaining':['Qualified PCB revision, display pairing and service documentation/authorized bench.','Licensed target-matched CE 2.12 SH4 BSP/SDK, services and two independent normal sessions.','Live W32A, CDFS/original BeNeLux, Data Manager, native routing/graphics, then authorized stationary physical proof.']}],
        'physical_or_road_test_authorized':False,'city_window_union_is_intercity_network':False})
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('repo','lanes','private'):p.add_argument(k)
    report(**vars(p.parse_args()))
