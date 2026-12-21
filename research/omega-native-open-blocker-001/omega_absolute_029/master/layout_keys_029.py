"""Verify actual (parcel,slot) changes, separate from compression or mere offsets."""
import argparse,json,struct
from collections import Counter
from contextlib import closing
from pathlib import Path
from factory_029 import ro,pin,need,enc
def read_s7(p):
    p=Path(p);v={}
    with (p/'S7.spans').open('rb') as f:
        for page,at,n in json.loads((p/'DIRECTORY.json').read_bytes()):
            need(at==f.tell() and n>0,'noncontiguous relocated S7')
            for s,z,r in struct.iter_unpack('<HBI',f.read(7*n)):
                need(not z and (page,s) not in v,'bad S7');v[page,s]=r
        need(not f.read(1),'trailing S7')
    return v
def examine(a,b,x,y):
    s=read_s7(x);t=read_s7(y);ss=len(s);tt=len(t);st=Counter()
    with closing(ro(a)) as da,closing(ro(b)) as db:
        am,bm=[dict(d.execute('select * from meta')) for d in (da,db)]
        need(am['layout']=='a' and bm['layout']=='b' and am['geometry']==bm['geometry'] and am['profile']==bm['profile'],'not physical twins')
        cmd='select parcel,key,slot,other from slots order by parcel,key'
        for l,r in zip(da.execute(cmd),db.execute(cmd),strict=True):
            p,k,old,peer=l;P,K,new,Peer=r;need((p,k,peer)==(P,K,Peer),'source or peer differs')
            n0=s.pop((p,old),None);n1=t.pop((p,new),None);need(n0==n1,'source logical RD changed')
            st['physical_slot_rows']+=1
            st['physically_rekeyed_slots']+=old!=new
            st['named_rekeyed_s7_rows']+=old!=new and n1 is not None
        need(not s and not t and ss==tt,'orphan or inconsistent S7 owner')
    return dict(profile=am['profile'],a_fields=pin(a),b_fields=pin(b),logical_key_set_equal=True,physical_named_s7=ss,logical_named_memberships_identical=True,real_s8=0,stock_seams=0,**st)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('a','b','x','y'):p.add_argument(k)
    print(enc(examine(**vars(p.parse_args()))).decode(),end='')
