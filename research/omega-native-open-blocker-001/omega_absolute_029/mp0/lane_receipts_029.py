"""Render aggregate reproducible receipts from ephemeral per-occurrence evidence."""
import argparse,collections,json,sqlite3
from pathlib import Path
from dated_mp0_029 import D,fp,need,ro
def read(p):return json.loads(p.read_bytes())
def write(p,v):p.write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
def make(base,work,output):
    O=output;W=work
    e=read(O/'E5-TOPOLOGY-594.json');private=W/'E5-TOPOLOGY-594.NON_DRIVABLE.jsonl';need(fp(private)==e['private_all_sha256'],'per-edge ledger drift')
    rows=[json.loads(t) for t in private.read_text().splitlines()];assert len(rows)==594
    other=read(O/'STOCK-E5-SHAPE-CONTROL-029.json')
    write(O/'CRITICAL-BRIDGES-97.json',dict(undirected_only=True,total=e['critical'],private_critical_ledger_sha256=e['private_bridges_sha256'],split_sizes_aggregate=e['bridge_cut_smaller_component_buckets'],distinct_endpoint_ids_in_all_594=e['ordinary_s0_physical_witness']['typed_nodes'],all_critical_have_distinct_physical_s0_slots=all(r['ordinary_s0_slots'][0]!=r['ordinary_s0_slots'][1] for r in rows if r['undirected_cut_node_counts']),source_way_or_endpoint_referenced_in_any_restriction_edges=sum(bool(r['member_mentions']) for r in rows),exact_ordered_rule_legs_touching_any_collapsed=sum(len(r['ordered_rule_occurrences']) for r in rows),max_source_length_mm=max(r['source_mm'] for r in rows),native_s5_for_critical_edges=0,logical_edges_removed=0,stock_coincident_links_with_s10=other['counts']['flagged_s10'],stock_coincident_straight_links=other['counts']['straight_no_interior'],stock_sha256=other['physical_member_sha256'],release='NO_GO'))
    build=read(O/'DATED-MP0-BUILDS-029.json');prev=read(base/D/'omega_absolute_028/mp0/INTERPARCEL-TOPOLOGY-028.json');inter={}
    for name,tw in sorted(build.items()):
        a,b=tw['a'][0],tw['b'][0];prior=prev[{'multiregion-windows':'union'}.get(name,name)]
        need(a['logical_sha256']==b['logical_sha256'] and a['physical_sha256']!=b['physical_sha256'],'not physical twins')
        # Fraction of physical S5 key slots that actually move (byte compression does not count).
        with sqlite3.connect(ro(W/(name+'-a.NON_DRIVABLE.sqlite')),uri=True) as db:
            db.execute('attach database ? as b',(ro(W/(name+'-b.NON_DRIVABLE.sqlite')),))
            common,moved=db.execute('select count(*),sum(x.slot!=y.slot) from main.slots x join b.slots y on x.parcel=y.parcel and x.key=y.key').fetchone();need(common==a['physical_spans'],'twin placements mismatch')
        inter[name]=dict(prior_boundary_pairs=prior['typed_reciprocal_geometry_pairs'],current_pairs=a['reciprocal_pairs'],delta=a['reciprocal_pairs']-prior['typed_reciprocal_geometry_pairs'],source_copies=prior['original_copy_occurrences'],held_foreign_xy=a.get('HOLD_DISTINCT_FOREIGN_IDS_AT_ONE_S2_XY',0),all_placements=common,changed_physical_s5_slots=moved,coincident_typed_local_xy_groups=a['duplicate_local_xy_groups'],A_file=a['file_sha256'],B_file=b['file_sha256'],logical_sha256=a['logical_sha256'],stock_transitions=0,road_permissions=0)
    write(O/'INTERPARCEL-CONFORMANCE-029.json',dict(regions=inter,complete_mp0=False,scope='Identical logical graph of confirmed portions, new physical slot assignments. No native transition proof. Profile counts overlap.'))
    h=read(O/'HISTORICAL-UNRESOLVED-123.json');p={}
    for region in ('h26','union'):
        base_result=read(W/(region+'-rules-summary.json'));a,b=[read(W/(region+'-armtrace-'+ed+'.json')) for ed in ('a','b')]
        need(a['rule_results_sha256']==b['rule_results_sha256'] and a['physical_bindings']==b['physical_bindings'] and a['active_s4_spans']==b['active_s4_spans'],'rule evidence not logically invariant')
        p[region]=dict(new_actual_S5_spans_and_typed_joins=a['physical_bindings'],partial_s4_spans=a['active_s4_spans'],physical_rule_map={'A':a['private_rule_physical_mapping_sha256'],'B':b['private_rule_physical_mapping_sha256']},physical_S4_transport={'A':a['active_s4_file_sha256'],'B':b['active_s4_file_sha256']},logical_digest=a['rule_results_sha256'],source_formal_automaton=base_result,native_s4_s5_rule_encoding=0)
    write(O/'SEMANTIC-REPRESENTABILITY-029.json',dict(profiles=p,historical_strict_rules_missing=h['unresolved_historical_rules'],historical_strict_missing_unique_arms=h['missing_unique_rule_arms'],source_permissions_added=0,stock_rules_emitted=0,scope='The 12 strict failures are not promoted: current partial-field layout is a different structure. Source-only unknown states stay HELD. Active S4 masks encode endpoint incidence, not allowed movement. Degree-two arm order is a LAB convention only.'))
    stages={}
    for size in (1,5):
        a,b=[read(W/('pisochyn-'+str(size)+'-'+ed+'.json')) for ed in 'ab'];need(a['logical_sha256']==b['logical_sha256'],'staged mismatch');stages[str(size)]={'a':a,'b':b}
    write(O/'STAGED-PARCELS-029.json',dict(profile='pisochyn',internal_to_selected_parcels_only=True,stages=stages,full_city=inter['pisochyn'],largest_union=inter['multiregion-windows'],native_acceptance=False))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','work','output'):p.add_argument(k,type=Path)
    make(*vars(p.parse_args()).values())
