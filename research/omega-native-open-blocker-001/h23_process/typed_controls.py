"""Proof that one split occurrence may reissue two references, never one guess."""
import json,sys
from struct import pack_into
from copy import deepcopy
from pathlib import Path
from typed_reissue import Graph,Ref,S4,S5,canon,sha,issue,request_successor,need
from occurrence_binding import OLD

pa,pb='1'*64,'2'*64
identity_row=[1,2,0,9,10,'a'*64,'b'*64]; ident=sha(canon(identity_row))
def bound(pin,copies):
    return dict(schema='mp0-osm-occurrence-binding-v1',source_sha256='f'*64,mp0_sha256=pin,records={ident:[identity_row,copies]},release='NO_GO',native_accepted=False)

def rejected(func,text):
    try: func()
    except ValueError as e:
        need(text in str(e),'wrong rejection')
        return str(e)
    raise AssertionError('negative unexpectedly admitted')

a=bound(pa,[[0,[9,10]]]); b=bound(pb,[[0,[9]],[4096,[10]]])
old=Graph(pa,({'nodes':{0:{},1:{}},'edges':[1]},))
new=Graph(pb,({'nodes':{0:{}},'edges':[1]},{'nodes':{1:{}},'edges':[1]}))
result=request_successor(Ref(pa,S5,0,0),old,new,ident,a,b,old_pin=sha(canon(a)),new_pin=sha(canon(b)))
need(result==('NO_UNIQUE_PHYSICAL_COPY_AFTER_OWNERSHIP_CHANGE',None),'split guessed')
rd=bytearray(154);pack_into('<HII',rd,84,4,1,154);rd=bytes(rd)
r=[[1,2,0,9,10,0,0,[[0,0],[1,0]]]]
p=dict(schema='h22-dual-rd-bindings-v1',release='NO_GO',pins=dict(mp0_sha256=pb,source_sha256='f'*64,rd_sha256=sha(rd)),records=r,records_sha256=sha(canon(r)))
_,e=issue(new,b,sha(canon(b)),rd,p,sha(canon(p)))
need(e['physical_s5_refs']==2,'fresh dual copies absent')
negative={}
for kind in ('reciprocal','city'):
    q=deepcopy(p)
    if kind=='reciprocal': q['records'][0][-1].pop()
    else: q['records'][0][5]=1
    q['records_sha256']=sha(canon(q['records']))
    negative[kind]=rejected(lambda:issue(new,b,sha(canon(b)),rd,q,sha(canon(q))), 'incomplete' if kind=='reciprocal' else 'city')
g=Graph.load(*map(Path,sys.argv[1:]),OLD)
g.resolve(Ref(OLD,S5,0,614),S5)
negative['genuine_old_s4_continuation']=rejected(lambda:g.resolve(Ref(OLD,S4,0,614),S4),'not an S4 head')
negative['stale_graph']=rejected(lambda:g.resolve(Ref(pb,S5,0,614),S5),'stale')
print(json.dumps(dict(fresh_copy_count=2,transition=result[0],negative=negative,release='NO_GO'),sort_keys=True,indent=2))
