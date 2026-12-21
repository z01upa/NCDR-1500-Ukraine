"""Read neutral typed graph directly. Iterative low-link and independent component labelling on two CSR subgraphs."""
from array import array
from collections import Counter
from contextlib import closing
import argparse, hashlib, json, sqlite3
from pathlib import Path
from multiscale_029 import pin,steps,need

def array0(n):return array('i',[0])*n
def audit(rows):
    nodes={};aa=array('i');bb=array('i');degree=array('i');held=bytearray();keys={};same=0
    def vertex(key):
        idx=nodes.get(key)
        if idx is None:idx=len(nodes);nodes[key]=idx;degree.append(0)
        return idx
    for n,(k,a,b,x,y,u,v) in enumerate(rows):
        a,b=vertex(a),vertex(b);aa.append(a);bb.append(b);degree[a]+=1;degree[b]+=1
        short=(steps(x),steps(y))==(steps(u),steps(v));held.append(short)
        if short:keys[n]=k;same+=int((x,y)==(u,v))
    V=len(nodes);del nodes
    off=array('i',[0])
    for d in degree:off.append(off[-1]+d)
    ix=off[:];adj=array0(off[-1])
    for e,(a,b) in enumerate(zip(aa,bb)):
        adj[ix[a]]=e;ix[a]+=1;adj[ix[b]]=e;ix[b]+=1
    num=array0(V);low=array0(V);parent=array('i',[-1])*V;cursor=off[:];clock=0;bridges=set();full=0
    for root in range(V):
        if num[root]:continue
        full+=1;clock+=1;num[root]=low[root]=clock;stack=[root]
        while stack:
            v=stack[-1]
            if cursor[v]<off[v+1]:
                e=adj[cursor[v]];cursor[v]+=1
                if e==parent[v]:continue
                u=aa[e]^bb[e]^v
                if num[u]:low[v]=min(low[v],num[u])
                else:
                    parent[u]=e;clock+=1;num[u]=low[u]=clock;stack.append(u)
            else:
                stack.pop();e=parent[v]
                if e!=-1:
                    u=aa[e]^bb[e]^v
                    if low[v]>num[u] and held[e]:bridges.add(e)
                    low[u]=min(low[u],low[v])
    comp=array('i',[-1])*V;after=0
    for root in range(V):
        if comp[root]>=0:continue
        stack=[root];comp[root]=after
        while stack:
            v=stack.pop()
            for j in range(off[v],off[v+1]):
                e=adj[j]
                if held[e]:continue
                u=aa[e]^bb[e]^v
                if comp[u]<0:comp[u]=after;stack.append(u)
        after+=1
    st=Counter();h=hashlib.sha256();bkeys=hashlib.sha256()
    for e,k in sorted(keys.items(),key=lambda kv:kv[1]):
        label='BRIDGE_IN_FULL_UNDIRECTED_SOURCE' if e in bridges else ('ALTERNATE_PATH_WITHOUT_ANY_E5_HOLD' if comp[aa[e]]==comp[bb[e]] else 'ALTERNATE_PATH_REQUIRES_OTHER_E5_HOLD');st[label]+=1
        h.update((json.dumps([k,label],separators=(',',':'))+'\n').encode())
        if e in bridges:bkeys.update((k+'\n').encode())
    return dict(vertices=V,edges=len(aa),before=full,after_all_short_hidden=after,held=len(keys),same_e7=same,classes=dict(st),all_classification_sha256=h.hexdigest(),sorted_critical_keys_sha256=bkeys.hexdigest(),method='iterative full-graph Tarjan low-link with exact parent edge, plus independent DFS with all E5-held edges omitted; retains isolated vertices and parallel edges',movement_permissions=0,source_edits=0)
def source(repo,geometry):
    sha=pin(geometry);r=Path(repo)/'research/omega-native-open-blocker-001/omega_absolute_028/topology'
    refs=[json.loads((r/p).read_text()) for p in ['E5-H26-TOPOLOGY-IMPACT-028.json','E5-TOPOLOGY-IMPACT-028.json']]
    ref=next((q for q in refs if q['geometry_sqlite_sha256']==sha),None);need(ref,'unqualified geometry pin')
    with closing(sqlite3.connect(Path(geometry).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        ans=audit(db.execute('select key,a,b,ax,ay,bx,by from segments order by key'))
    need((ans['before'],ans['after_all_short_hidden'],ans['held'],ans['same_e7'],ans['classes'])==(ref['full_source_components'],ref['retained_only_components'],ref['e5_holds'],ref['identical_e7_coordinates'],ref['held_dispositions']),'independent reconstruction disagrees')
    return dict(ans,geometry_sqlite_sha256=sha,profile=ref['profile'])
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo');p.add_argument('geometry');args=p.parse_args()
    print(json.dumps(source(**vars(args)),sort_keys=True,indent=2))
