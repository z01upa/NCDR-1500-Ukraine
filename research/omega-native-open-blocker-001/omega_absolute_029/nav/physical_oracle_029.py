"""Independent check of reciprocal local incidence and physically bound OSM sequences.
Does not use the prior physical_join or machine evaluators. Lab layers only.
"""
from collections import Counter, defaultdict
from contextlib import closing
import argparse,hashlib,json,sqlite3,sys
from pathlib import Path
from multiscale_029 import setup,pin,steps,need
def physical(repo,geo,mp0,cross,ledger):
    root=setup(repo);sys.path.insert(0,str(root/'map_factory_002'))
    from h26_metric_readback import parse_mp0
    accepted={json.loads((root/f'omega_absolute_028/navigation/TOPOLOGY-ORACLE-028-{e}.json').read_bytes())['mp0_sha256'] for e in 'ab'}
    expect=json.loads((root/'omega_absolute_026/completion/navigation/H26-JOINT-RULES-026.json').read_bytes())
    need(pin(geo)=='328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2' and pin(mp0) in accepted and pin(cross)=='1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7' and pin(ledger)==expect['ledger_sha256'],'cross-edition input')
    pp=parse_mp0(Path(mp0).read_bytes(),2976).parcels;rows=json.loads(Path(cross).read_bytes())['records'];bound={};touch=defaultdict(set);rev=[];bad=Counter();idloc=set()
    with closing(sqlite3.connect(Path(geo).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        src={(w,o):(k,a,b,(steps(x),steps(y)),(steps(u),steps(v))) for k,w,o,a,b,x,y,u,v in db.execute('select key,way_id,ordinal,a,b,ax,ay,bx,by from segments')}
    for w,o,a,b,f,h,t,cps in rows:
        ab=[a,b];xy=[]; local=[set(),set()];raw_pair=[]
        for i,j,e0,e1 in cps:
            p=pp[i];ends=p.edges[j].ends
            need(ends==(tuple(e0),tuple(e1)) and (i,j) not in idloc,'wire mismatch');idloc.add((i,j))
            ends=ends if f else ends[::-1]
            pair=tuple((p.foreign if remote else p.positions)[z] for remote,z in ends);xy.append(pair)
            for s,(remote,z) in enumerate(ends):
                if not remote:
                    need(j in p.heads[z],'missing real S4-to-S5 reference')
                    local[s].add((i,z));touch[(i,z,ab[s])].add((w,o))
            raw_pair.append(tuple(None if ext else (i,z) for ext,z in ends))
        if len(cps)==2:
            need(xy[0]==xy[1] and all(len(s)==1 for s in local) and all(row.count(None)==1 for row in raw_pair),'invalid complementary copies')
            rev.append(((w,o),a,b,local))
        elif len(cps)!=1:raise ValueError('unexpected physical multiplicity')
        if (w,o) in src:
            k,aa,bb,p,q=src[w,o];need((aa,bb)==(a,b),'typed source disagreement')
            if xy[0]==(p,q):bound[k]=(a,b,local)
            else:bad[k]='COORDINATE_MISMATCH'
    witnesses=Counter()
    for ko,a,b,(ll,rr) in rev:
        ls=touch[(*next(iter(ll)),a)]-{ko};rs=touch[(*next(iter(rr)),b)]-{ko}
        witnesses['BOTH_ENDS' if ls and rs else ('NO_DISTINCT_NEIGHBOUR_AT_ONE_END' if ls or rs else 'NO_DISTINCT_NEIGHBOUR_AT_EITHER_END')]+=1
    rules=Counter();types=Counter();nsteps=Counter();missing=Counter();missingkeys=set()
    for line in Path(ledger).open():
        x=json.loads(line);seq=x['ordered_edges']
        if not seq:rules['UNBOUND_SOURCE']+=1;continue
        edgekeys=[k[:-1] for k in seq];reasons={bad.get(k,'NO_PHYSICAL_BINDING') for k in edgekeys if k not in bound}
        if reasons:
            rules['HELD_ABSENT_PHYSICAL_ARM']+=1;missing['/'.join(sorted(reasons))]+=1;missingkeys.update(k for k in edgekeys if k not in bound);continue
        legs=[]
        for tok in seq:
            a,b,(ll,rr)=bound[tok[:-1]]
            legs.append((a,b,ll,rr) if tok[-1]=='+' else (b,a,rr,ll))
        joint=[(la[1]==lb[0],la[3]&lb[2]) for la,lb in zip(legs,legs[1:])]
        # Any middle leg entering/leaving different parcels must have complementary placements of that SAME typed segment.
        if any(not typed or len(heads)!=1 for typed,heads in joint):rules['HELD_NONUNIQUE_LOCAL_JUNCTION']+=1;continue
        switches=sum(next(iter(l[1]))[0]!=next(iter(r[1]))[0] for l,r in zip(joint,joint[1:]))
        nsteps[switches]+=1;rules['BOUND_TYPED_PHYSICAL']+=1;types[x['source_binding']]+=1
    return dict(mp0_sha256=pin(mp0),geometry_sha256=pin(geo),crosswalk_sha256=pin(cross),source_rule_ledger_sha256=pin(ledger),s5_rows=len(idloc),reciprocal_pairs=len(rev),seam_neighbours=witnesses,rule_results=rules,source_binding_types=types,complementary_copy_switches_per_bound_chain=nsteps,physical_hold_causes=missing,unbound_distinct_source_arms=len(missingkeys),native_transitions=0,movement_permissions=0,route_calculation=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','geo','mp0','cross','ledger'):p.add_argument(n)
    print(json.dumps(physical(**vars(p.parse_args())),sort_keys=True,indent=2))
