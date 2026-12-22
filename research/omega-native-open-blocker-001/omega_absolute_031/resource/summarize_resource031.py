"""Produce publication-safe resource receipts. Refuses missing required original editions by default."""
import argparse, collections, json, hashlib, itertools
from pathlib import Path
REQ=set('7178 7182 7183 7184 7185 7186 7187 7188'.split())
T=Path('research/omega-native-open-blocker-001/omega_absolute_029')
def read(p):return json.loads(p.read_bytes())
def write(p,v):
    p.write_text(json.dumps(v,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
def total(xs):
    c=collections.Counter()
    for x in xs:c.update(x)
    return dict(c)
def run(base,obs,search,out,partial):
    docs={p.stem:read(p) for p in sorted(obs.glob('*.json')) if p.stat().st_size and 'conditional_compilation' in read(p)}
    assert docs and all(k==z['edition'] for k,z in docs.items())
    if not partial and set(docs)!=REQ:raise ValueError('missing regional receipt(s)')
    d={k:z['source_sha256'] for k,z in docs.items()};common={'prerequisite_base':'98c33386086fafbd158c8c2d2dda1a0b578ab7c6','fresh_read_originals':d,'excluded_service_CD_7190':True,'expected_but_not_read':sorted(REQ-set(d)),'status':'LAB / NON_DRIVABLE','native_accepted':False,'edition_totals_not_unique_geographic_entities':True}
    def report(name,o):write(out/name,common|o)
    # Freeze edition roles before the holdout results are used. Distinct regions, not random row splits.
    common['comparison_design']={'discovery_edition':'7184','holdout_by_edition':['7186','7187'],'holdouts_observed':sorted({'7186','7187'}&set(docs)),'other_editions':'cross-region replications; overlapping features not claimed statistically independent','counterexample_criterion':'one actual source-qualified counterexample rejects a universal hypothesis in its domain'}
    p={k:z['pdx'] for k,z in docs.items()}
    report('PDX-SELECTION-031.json',dict(per_edition=p,aggregate={'membership':total(z['context_membership'] for z in p.values()),'alias_matches':total(z['city_alias_matched'] for z in p.values())},
           sampling='Every row and bucket in each listed original. Selection compared with exact multiplicity; matched alias groups remove only city selector and city display spelling. Does not enumerate facilities absent from both catalogues.',
           controls='Two hypotheses: choose smallest vs largest city id when all non-city row properties are identical. A non-zero counter rejects that hypothesis. Selection conflicts for the same category/city/XY/S5 key show these features are not sufficient.',
           conditional_physical_compilation={k:{a:v for a,v in z['conditional_compilation'].items() if a.startswith('pdx')} for k,z in docs.items()},
           author_policy='An independently reviewed, exhaustive, explicitly selected author catalogue can supply a declared LAB policy, not OEM selection. No complete qualified Ukrainian membership + exact physical access binding was supplied. No inferred address or vehicle access.',new_complete_containers=0))
    intr={k:z['intersections'] for k,z in docs.items()}
    report('IOF-IL-DIFFERENTIAL-031.json',dict(per_edition=intr,aggregate={'paired_decisions':total(z['rows_by_outcome'] for z in intr.values()),'both_explicit_reverse':total(z['reciprocal_on_both_explicit'] for z in intr.values())},
           matched_design='Up to 128 deterministic equally spaced MP0 directory parcels per edition. Reconstruct typed head incidence from S5 sides and require equality with stored S4 branches/side bits. Consider different incident arms, qualified S7/S8/S9 owner association, same administrative owner city and explicit owner list. Compare actually listed at this head, listed elsewhere and absent in that complete directed list. Implicit mode is unknown, never negative.',
           limits='Sample not random or representative. Missing/different heads are not proofs a junction does not exist. Geographically overlapping editions must not be treated as independent Bernoulli trials. Extent convergence is neither a directed selection rule nor OEM open.',
           conditional_physical_compilation={k:{a:v for a,v in z['conditional_compilation'].items() if a.startswith(('iof','il_'))} for k,z in docs.items()},new_complete_containers=0))
    zs={k:z['zone'] for k,z in docs.items()}
    contrasts=collections.Counter()
    for a,b in itertools.combinations(zs,2):
        x,y=zs[a],zs[b];coarse=(x['ordinary_descriptor'],x['resource_transports'])==(y['ordinary_descriptor'],y['resource_transports'])
        contrasts['different_edition_pairs']+=1
        if coarse:contrasts['same_descriptor_and_nine_transports']+=1
        if x['ordinary_stem_digest']!=y['ordinary_stem_digest'] and coarse:contrasts['different_db_stem_same_descriptor_and_transports']+=1
    report('ZONE-METADATA-CONTRACT-031.json',dict(per_edition={k:{a:v for a,v in z.items() if a!='ordinary_stem_digest'} for k,z in zs.items()},cross_edition_metadata_only=dict(contrasts),facts='Ordinary declaration stem agrees with independent CDROM.TOC db key; descriptor and nine GIS resource transports classified. Role presence is not mandatory-use proof.',limits='Did not parse beyond the ordinary DB descriptor, and did not inspect other roles or systems of authenticity. No authored default/mode/optionality or target-open result follows from metadata. No new ZONE.CFG.',new_complete_containers=0))
    neg={k:z['negative_mutations'] for k,z in docs.items() if 'negative_mutations' in z};joins=[read(w) for w in sorted(search.glob('*.join031.json')) if w.stat().st_size]
    targets={(pr,l) for pr in ('pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows') for l in 'ab'}
    checked={(z['profile'],z['layout']) for z in joins}
    if not partial and checked!=targets:raise ValueError('missing independent physical/source join(s)')
    dual={};private_runs={}
    for z in joins:
        pr,l=z['profile'],z['layout'];receipt=read(search/(pr+'-'+l+'.receipt.json'))
        assert receipt['verified']['manifest_sha256']==z['physical_search_manifest_sha256']
        private_runs.setdefault(pr,{})[l]={'six_search_roles':['CT','CL','RT','RL','RD','CTY'],'physical_road_slots':z['reads'],'qualified_ways_by_rd_owner':z['distinct_ways_by_owner'],'rd_count':z['validated_rd'],'logical_bindings_sha256':receipt['verified']['logical_bindings_sha256'],'physical_bindings_sha256':z['physical_bindings_sha256'],'elapsed_seconds_by_stage':{x['stage']:x['elapsed_seconds'] for x in receipt['run']},'peak_rss_kib_by_stage':{x['stage']:x['peak_rss_kib'] for x in receipt['run']},'search_output_bytes':receipt['disk_bytes_search']}
    for pr,ab in private_runs.items():
        if set(ab)=={'a','b'}:
            dual[pr]={'same_logical_bindings':ab['a']['logical_bindings_sha256']==ab['b']['logical_bindings_sha256'],'different_physical_binding_digest':ab['a']['physical_bindings_sha256']!=ab['b']['physical_bindings_sha256']}
            assert dual[pr]['same_logical_bindings']
    report('DATED-PHYSICAL-SEARCH-JOINS-031.json',dict(per_edition=private_runs,twins=dual,absent=sorted([list(x) for x in targets-checked]),full_dated_mp0=False,native=False,scope='Six named-search LAB containers to detached slots, exact endpoints, OSM geometry and admin/road. Regional overlaps are not additive. Timings are actual one clean pass per layout of already established roles, not two clean new containers.'))
    report('RESOURCE-NEGATIVES-031.json',dict(original_negative_runs=neg,design=['PDX substitute another original city alias while every non-city byte is equal.','IL replace selected target with absent same-owner same-city candidate physically incident at the very same head. Independently reread owner IL selection.'],source_chain_negatives=[{'profile':z['profile'],'layout':z['layout'],'negative':z['genuine_semantic_negative_controls']} for z in joins],published_proprietary_rows=0))
    row={'MP0':['S4','S5','S7'],'PDX':['reviewed primary/secondary membership','category/context selectors','exact MP0 S5','CTY','RD','TYP'],'IOF':['directed owner ledger','RD','IL row extents'],'IL':['directed selected heads','typed MP0 S4/S5','RD','TYP','IOF'],'ZONE.CFG':['documented authored profile','supported target-open environment'],'search':['CT','CL','RT','RL','RD','CTY','detached S7/S5/S0','pinned OSM way and endpoints','administrative domain']}
    report('RESOURCE-DEPENDENCY-GRAPH-031.json',dict(dependencies=row,joined_private_edition_readbacks=joins,full_new_dated_mp0=False,real_s8_generated=0))
    m=read(base/T/'master/FULL-RESOURCE-MATRIX-029.json')
    profiles={}
    for pr,v in m['profiles'].items():
        roles={}
        for role,r in v['roles'].items():
            roles[role]={'FIELD_CONFIRMED':r['FIELD_CONFIRMED'],'SECTION_CONFIRMED':r['SECTION_CONFIRMED'],'COMPLETE_LAB_CONTAINER':r['COMPLETE_LAB_CONTAINER'],'CROSS_RESOURCE_CONFORMANCE_029':r['CROSS_RESOURCE_CONFORMANCE'],'NATIVE_ACCEPTANCE':False,
            'fresh_031_search_crosscheck':role in {'CT','CL','RT','RL','RD','CTY'} and any(x['profile']==pr for x in joins)}
        profiles[pr]={'roles':roles,'baseline_complete_of_12':v['complete_of_12'],'new_complete_from_this_lane':0,'native_of_12':0}
    report('FULL-RESOURCE-MATRIX-031.json',dict(profiles=profiles,denominator=m['denominator'],TYP='outside denominator; no new semantic rule',scope='031 resource lane baseline+incremental registry. LAB counts without fresh 031 checks are historical, not newly tested. Master reports other lanes. All private original recompiled field sections are conditional, not authored complete publications.'))
if __name__=='__main__':
    a=argparse.ArgumentParser();[a.add_argument(v,type=Path) for v in ('base','obs','search','out')];a.add_argument('--partial',action='store_true');o=a.parse_args();run(o.base,o.obs,o.search,o.out,o.partial)
