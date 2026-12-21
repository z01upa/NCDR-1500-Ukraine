"""Physical source-trace oracle over complete historical LAB MP0. No route search or permissions."""
import argparse,collections,hashlib,json,sqlite3,sys
from pathlib import Path
from contextlib import closing
from fea_container_028 import STAGES,need,pin,sealed
def e5(x):
    q,r=divmod(x,100);return q+int((r==50 and q%2) or r>50)
def physical_join(arms):
    """Each arm: (typed origin,dest, choices). Choices are true local S4 heads, not XY.
    An internal copy switch is diagnostic only and needs a registered reciprocal copy.
    """
    if not arms:return 'NO_ARMS',0
    switches=0;last_choices=None
    for (a,b,ends),(c,d,starts) in zip(arms,arms[1:]):
        if b!=c:return 'DIFFERENT_TYPED_NODE',0
        left={tail for _,tail in ends if tail is not None}
        right={head for head,_ in starts if head is not None}
        if len(left & right)!=1:return 'NO_UNIQUE_LOCAL_S4_JOIN',0
        node=next(iter(left & right))
        if last_choices is not None:
            # Same S5 placement can connect both local heads; otherwise this leg must
            # have two copies with complementary local and remote ends.
            if (last_choices,node) not in ends:
                if len(ends)!=2 or set(ends)!={(last_choices,None),(None,node)}:return 'NO_RECIPROCAL_COPY',0
                switches+=1
        last_choices=node
    return 'TYPED_AND_LOCAL_S4',switches
def run(repo,geo,cross,mp0,mpin,ledger,store):
    root=Path(repo)/STAGES;sys.path[:0]=[str(root/'map_factory_002'),str(root/'omega_absolute_026/completion/navigation')]
    from h26_metric_readback import parse_mp0
    from semantic_machine_026 import evaluate
    expect=json.loads((root/'omega_absolute_026/completion/navigation/H26-JOINT-RULES-026.json').read_bytes())
    sealed(geo,'328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2');sealed(cross,'1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7')
    sealed(mp0,mpin);sealed(ledger,expect['ledger_sha256']);machine=[]
    for k in ('topology_sha256','machine_sha256'):
        p=Path(store)/expect[k];sealed(p,expect[k]);machine.append(json.loads(p.read_bytes()))
    lines=[json.loads(s) for s in Path(ledger).read_text().splitlines()];seqs=[r for r in lines if r['ordered_edges']]
    keys={k[:-1] for r in seqs for k in r['ordered_edges']};pages=parse_mp0(Path(mp0).read_bytes(),2976).parcels;hist=json.loads(Path(cross).read_bytes())['records']
    with closing(sqlite3.connect(Path(geo).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        ways={ (w,o):(k,a,b,(e5(x),e5(y)),(e5(u),e5(v))) for k in keys for w,o,a,b,x,y,u,v in db.execute('select way_id,ordinal,a,b,ax,ay,bx,by from segments where key=?',(k,))}
    bound={};diag=collections.Counter();out=collections.Counter();s=hashlib.sha256()
    for w,o,a,b,forward,h0,h1,placements in hist:
        if (w,o) not in ways:continue
        k,s0,s1,p0,p1=ways[w,o];need((a,b)==(s0,s1) and (a<b)==forward,'typed ID drift')
        options=[];good=True
        for pi,j,h,t in placements:
            pp=pages[pi];e=pp.edges[j];need(e.ends==(tuple(h),tuple(t)),'crosswalk locality changed')
            ordered=e.ends if forward else e.ends[::-1]
            pts=tuple((pp.foreign if foreign else pp.positions)[i] for foreign,i in ordered)
            good &= pts==(p0,p1)
            options.append(tuple(None if foreign else (pi,i) for foreign,i in ordered))
        if good:bound[k]=(a,b,options)
    for r in seqs:
        seq=r['ordered_edges'];arms=[]
        for tok in seq:
            if tok[:-1] not in bound:break
            a,b,options=bound[tok[:-1]]
            if tok[-1]=='-':a,b=b,a;options=[(y,x) for x,y in options]
            need(machine[0].get(tok)==['n'+str(a),'n'+str(b)],'native/typed source binding mismatch');arms.append((a,b,options))
        state='HOLD_MISSING_VERIFIED_PHYSICAL_ARM';sw=0;verdict='HELD'
        if len(arms)==len(seq):
            state,sw=physical_join(arms)
            if state=='TYPED_AND_LOCAL_S4':
                req=dict(schema='omega025/sequence/1',complete_history=True,legs=[dict(edge=k,start=250000 if i==0 else 0,end=750000 if i==len(seq)-1 else 1000000) for i,k in enumerate(seq)])
                v=evaluate(*machine,req);need(not v['native_route'] and not v['road_permissions'] and v['status'] in ('HELD','BLOCKED'),'unsafe result');verdict=v['status']
        out[state+'/'+verdict]+=1;diag['confirmed_source_chains_with_reciprocal_copy_switch']+=int(sw>0);diag['internal_reciprocal_copy_switches']+=sw
        diag[r['source_binding']+'/'+state]+=1
        s.update((json.dumps([r['source_relation'],state,sw,verdict],separators=(',',':'))+'\n').encode())
    return dict(schema='omega028/typed-physical-sequence/oracle-v1',mp0_sha256=mpin,source_sha256=pin(geo),bound_source_rules=len(seqs),source_held=len(lines)-len(seqs),requested_unique_legs=len(keys),physically_bound_unique_legs=len(bound),joint_results=dict(out),diagnostics=dict(diag),canonical_result_sha256=s.hexdigest(),new_native_seams=0,road_permissions=0,official_routing=False,
      scope='A typed OSM match, corresponding directed S5, and one shared local S4 head for each turn; a copy switch is counted only for two complementary placements of the same crosswalk leg. Not native route acceptance.')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','geometry','crosswalk','mp0','mp0_sha256','private_ledger','store'):p.add_argument(k)
    a=p.parse_args();print(json.dumps(run(*vars(a).values()),sort_keys=True,indent=2))
