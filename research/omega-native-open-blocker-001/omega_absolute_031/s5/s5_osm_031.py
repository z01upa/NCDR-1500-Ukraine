"""Read the actual exact O25 SQLite logically; formal source predicates never become S5 permission bits."""
from pathlib import Path
import argparse,collections,json
from dated_mp0_031 import module,readonly
from s5_corpus_031 import dump
def stats(base,g):
    old=module(base);mod,n,*_=old.setup(base);pin,r=mod.qualify(n,g);c=collections.Counter();families=collections.Counter()
    with readonly(g) as db:
        for kind,id,rule,val,disp in db.execute('select * from policies order by kind,id,rule'):
            if disp!='SOURCE_ONLY_NO_OEM_ENCODING':raise ValueError('mixed source policy status')
            if rule=='oneway' or rule.startswith('oneway:'):families['explicit_oneway_source_tag']+=1
            if ':conditional' in rule.split(':',1)[-1] or 'conditional' in rule.split(':'):families['conditional_tag']+=1
            if rule=='barrier':families['barrier_tag']+=1
            if rule in ('bridge','tunnel','layer','level'):families['grade_or_structure_tag']+=1
            if rule in ('access','vehicle','motor_vehicle','motorcar'):families['explicit_access_hierarchy_term']+=1
        for rid,t in db.execute('select id,tags from restrictions order by id'):
            tags=json.loads(t);rows=list(db.execute('select ordinal,kind,role,state from members where relation_id=? order by ordinal',(rid,)))
            c['candidate_restrictions']+=1
            current=tags.get('restriction','')
            if current.startswith('no_'): c['unqualified_no_predicate']+=1
            elif current.startswith('only_'): c['unqualified_only_predicate']+=1
            else:c['other_or_qualified_predicate']+=1
            c['with_via_way_source_member']+=int(any(r[1:3]==('way','via') for r in rows))
            c['unresolved_member_outside_geometry_or_missing']+=int(any(r[-1]!='IN_GEOMETRY' for r in rows))
            c['with_any_conditional_or_except']+=int(any('conditional' in z.split(':') or z=='except' for z in tags))
        c['segments']=db.execute('select count(*) from segments').fetchone()[0]
    return {'geometry_sha256_actual':pin,'profile':r['profile'],'tag_occurrences':dict(families),'relation_counts':dict(c),'interpretation':'Counts are tag/member predicates, not number of bound allowed movements. Relations can contribute to different dimensions. No new S5 permission.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('out',type=Path);p.add_argument('geometry',type=Path,nargs='+');a=p.parse_args()
    prior=json.loads((a.base/'research/omega-native-open-blocker-001/omega_absolute_029/mp0/SEMANTIC-REPRESENTABILITY-029.json').read_text())
    doc={'ordinary_source_to_S5':{'adjacent_source_node_ids':'typed IDs and locality determine S0/S2 domain and local physical slots only after parcel assignment and qualified range check','noncoincident_quantized_direct_chord':'can generate independently verified straight length; not S10 metric, speed, travel distance or duration','no_intermediate_points_on_authored_consecutive_node_segment':'can declare absence of a shape entry in scoped LAB parcel; cannot infer how OEM would aggregate or split the original OSM way','oneway':'source direction relative to ordered way nodes; no OEM field proven','no/only turn':'coherent ordered relation/way/node identities and from/via/to required; relation may be incomplete or ambiguous; requires previous edge, not geometry','ordered via-way':'history of edges, not just two endpoints or one S5; cannot transfer as edge flag','conditional':'condition grammar, vehicle/date/time and local exceptions required; unsupported contexts HELD','barrier/access':'access qualifiers and device/vehicle distinction; never infer permission from missing data','grade-separated':'identical XY on different typed nodes does not link them; layer, tunnel, bridge do not independently encode a turn or permit a crossing'},'current_reads':[stats(a.base,g) for g in a.geometry],'historical_O29_union_receipt_not_new_test':{k:prior['profiles']['union']['source_formal_automaton'][k] for k in ('bound','relation_count','unbound','road_permissions','source_sha256')},'default_for_unknown':'HELD','generated_road_permissions':0}
    dump(a.out,doc)
