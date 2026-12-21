"""Cross-check two independent implementations on all connected fixture walks <= 9 legs."""
import argparse,copy,json,sys,tempfile
from pathlib import Path
from collections import Counter
from semantic_machine_026 import compile_policy,evaluate,persist
def run(base):
    nav=Path(base)/'research/omega-native-open-blocker-001/omega_absolute_025/navigation';sys.path.insert(0,str(nav));from oracle import validate
    p=json.loads((nav/'EXAMPLE-POLICY.json').read_text());controls={}
    paths=[]
    def visit(w):
        paths.append(w)
        if len(w)<9:
            for k,v in topo.items():
                if topo[w[-1]][1]==v[0]:visit(w+[k])
    topo,_=compile_policy(p)
    for k in topo:visit([k])
    def q(w):return dict(schema='omega025/sequence/1',complete_history=True,legs=[dict(edge=k,start=0,end=1000000) for k in w])
    p2=copy.deepcopy(p);p2['rules'][0]['mode']='ONLY'
    p3=copy.deepcopy(p2);p3['rules']+=p['rules'][:1];p3['rules'][-1]=dict(p3['rules'][-1],id='other')
    p4=copy.deepcopy(p);p4['coverage_complete']=False;p4['holds']=[dict(id='unresolved',edges=['T'],reason='INCOMPLETE_MEMBER')]
    p4['edges'][1]['status']='DENY'
    p5=copy.deepcopy(p);p5['rules'] += [dict(id='overlap',mode='ONLY',ordered_edges=['V1','V2','X'])]
    for name,pol in [('ordered_no',p),('ordered_only',p2),('conflict',p3),('denied_direction_and_incomplete',p4),('overlapping_suffix',p5)]:
        t,m=compile_policy(pol);ct=Counter()
        requests=[q(w) for w in paths]
        for variation in ['partial','incomplete_history','unknown_leg','disjoint']:
            req=q(['F','V1','V2','X'])
            if variation=='partial':req['legs'][1]['start']=5
            elif variation=='incomplete_history':req['complete_history']=False
            elif variation=='unknown_leg':req['legs'][1]['edge']='UNKNOWN'
            else:req['legs'][1]['edge']='F'
            requests.append(req)
        for req in requests:
            actual=evaluate(t,m,req);old=validate(pol,req);assert actual['status']==old['status'] and not actual['native_route'] and not actual['road_permissions'];ct[actual['status']]+=1
        controls[name]=dict(sorted(ct.items()))
    with tempfile.TemporaryDirectory() as d:
        builds=[persist(pol,d) for pol in (p,p2,p2)]
        assert [b['typed_topology']['rebuilt'] for b in builds]==[True,False,False] and [b['logical_policy']['rebuilt'] for b in builds]==[True,True,False]
        witness=q(['F','V1','V2','T'])
        states=[]
        for b in builds:
            states.append(evaluate(*[json.loads((Path(d)/b[k]['sha256']).read_bytes()) for k in ('typed_topology','logical_policy')],witness)['status'])
        assert states==['BLOCKED','NO_BLOCKER_IN_SCOPE','NO_BLOCKER_IN_SCOPE']
    return dict(scope='Fictional source-rule replay, typed topology only; not an OEM encoding or driving instruction',walks=len(paths),checks=sum(sum(c.values()) for c in controls.values()),controls=controls,change_no_to_only=states,real_routes=0,builds=builds)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repository');print(json.dumps(run(p.parse_args().repository),sort_keys=True,indent=2))
