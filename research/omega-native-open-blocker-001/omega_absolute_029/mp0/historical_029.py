"""Explain the prior 123 missing double witnesses and 12 missing rule mappings on pinned H26."""
import argparse,collections,contextlib,hashlib,json,sqlite3,sys,zipfile
from pathlib import Path
from dated_mp0_029 import D,need,ro,fp,dump
CROSS='1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7'
MP='2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
GEO='328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2'
RULES='d8f9e5bcc4a9f42e32fae701759ffd21bdcd997b133b8f5f497924e02537d4dc'
def examine(base,archive,geo,ledger,private):
    d=Path(base)/D;sys.path.insert(0,str(d/'map_factory_002'));from h26_metric_readback import parse_mp0
    mp=d/'map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab';need(fp(mp)==MP and fp(geo)==GEO and fp(ledger)==RULES,'historical pins')
    with zipfile.ZipFile(archive) as z:raw=z.read('FINAL-CROSSWALK.private.json')
    need(hashlib.sha256(raw).hexdigest()==CROSS,'crosswalk pin');records=json.loads(raw)['records'];pages=parse_mp0(mp.read_bytes(),2976).parcels
    with contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as db:
        source={(w,o):(k,a,b,(round_div(x),round_div(y)),(round_div(z),round_div(t))) for k,w,o,a,b,x,y,z,t in db.execute('select key,way_id,ordinal,a,b,ax,ay,bx,by from segments')}
    bykey={r[0]:r for r in source.values()};typeddegree=collections.Counter(j for row in source.values() for j in row[1:3]);histdegree=collections.Counter(j for _,_,a,b,*_ in records for j in (a,b))
    typed_group=collections.defaultdict(set);slotids={};lost={};known={};causes=collections.Counter();held=[];pairs=0;both=0
    for w,o,a,b,f,h0,h1,cp in records:
        k,aa,bb,l,r=source[w,o];need((a,b)==(aa,bb) and f==(a<b),'crosswalk logical join')
        dispositions=[];matches=True
        for pi,i,h,t in cp:
            pg=pages[pi];e=pg.edges[i];need(e.ends==(tuple(h),tuple(t)),'physical slot')
            coords=[]
            for (ext,j),node in zip(e.ends if f else e.ends[::-1],(a,b)):
                xy=(pg.foreign if ext else pg.positions)[j];coords.append(xy);typed_group[pi,ext,xy].add(node)
                need(slotids.setdefault((pi,ext,j),node)==node,'two typed IDs one S0/S2 slot')
                if not ext and len(cp)==2:
                    degree=len(pg.heads[j]);need(i in pg.heads[j] and degree<=histdegree[node]<=typeddegree[node],'actual S4 incidence')
                    if degree==1:
                        if typeddegree[node]==1:why='ENDPOINT_HAS_NO_OTHER_SOURCE_EDGE'
                        elif histdegree[node]==1:why='OTHER_SOURCE_EDGES_ABSENT_IN_H26_MP0'
                        else:why='OTHER_H26_EDGES_NOT_AT_THIS_HEAD'
                        dispositions.append(dict(node=node,physical_incidence=degree,historical_logical_degree=histdegree[node],source_degree=typeddegree[node],reason=why));causes[why]+=1
            matches&=(tuple(coords)==(l,r))
        known[k]=matches
        if len(cp)==2:
            pairs+=1
            if dispositions:held.append(dict(key=k,missing_local_witness=dispositions))
            else:both+=1
    for row in [json.loads(z) for z in Path(ledger).read_text().splitlines()]:
        seq=row['ordered_edges']
        if not seq:continue
        absent=[]
        for tk in seq:
            k=tk[:-1];need(k in bykey,'neutral key absent')
            if known.get(k):continue
            _,a,b,l,r=bykey[k]
            reason='H26_TYPED_OCCURRENCE_GEOMETRY_MISMATCH' if k in known else ('COLLAPSED_SAME_E5_OCCURRENCE_ABSENT_FROM_H26' if l==r else 'NONCOLLAPSED_OCCURRENCE_ABSENT_FROM_STRICT_CROSSWALK')
            absent.append(dict(key=k,reason=reason))
        if absent:lost[row['source_relation']]=absent
    private=Path(private);private.mkdir(parents=True,exist_ok=True)
    def ledgerwrite(name,rows):
        p=private/name;p.write_text(''.join(dump(x)+'\n' for x in rows));return fp(p)
    s=ledgerwrite('historical123.NON_DRIVABLE.jsonl',held);t=ledgerwrite('historical12.NON_DRIVABLE.jsonl',[dict(source_relation=k,unbound=v) for k,v in sorted(lost.items())])
    local_dups=sum(len(ns)>1 for (_,ext,_),ns in typed_group.items() if not ext);foreign_dups=sum(len(ns)>1 for (_,ext,_),ns in typed_group.items() if ext)
    return dict(mp0_sha256=MP,strict_crosswalk_sha256=CROSS,source_geometry_sha256=GEO,strict_physical_s5=sum(len(pg.edges) for pg in pages),strict_named_s7=sum(len(pg.names) for pg in pages),historical_pairs=pairs,both_ends_have_other_incidence=both,unresolved_three_edge_controls=len(held),by_number_of_missing_ends=dict(collections.Counter(len(x['missing_local_witness']) for x in held)),why_end_lacks_second_incidence=dict(causes),private_123_digest=s,groups_of_coincident_e5_with_distinct_source_ids=dict(S0=local_dups,S2=foreign_dups),strict_zero_chord_s5=sum((pg.foreign if e.ends[0][0] else pg.positions)[e.ends[0][1]]==(pg.foreign if e.ends[1][0] else pg.positions)[e.ends[1][1]] for pg in pages for e in pg.edges),unresolved_historical_rules=len(lost),causes_per_unique_missing_arm=dict(collections.Counter(v for v in {x['key']:x['reason'] for rows in lost.values() for x in rows}.values())),missing_unique_rule_arms=len({x['key'] for rows in lost.values() for x in rows}),rule_ledger_sha256=RULES,private_12_digest=t,native_transitions=0,road_permissions=0,scope='Physical incidence and exact typed-source join only. Negative witnesses are not traffic prohibitions.')
def round_div(v):
    a,r=divmod(v,100);return a+int(r>50 or (r==50 and a%2==1))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('base','archive','geo','rules_ledger','private'):p.add_argument(name,type=Path)
    a=p.parse_args();print(json.dumps(examine(*vars(a).values()),indent=2,sort_keys=True))
