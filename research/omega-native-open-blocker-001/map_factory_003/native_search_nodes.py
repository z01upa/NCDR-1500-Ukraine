"""NaviDB author CT/RT wire conversion and byte-comparator controls.

Stock conversion/comparison only. Host reads the ZIP1 pages, chooses the
city RT group and walks the tree between separate unchanged native calls.
No live Open/GetSelectableSet/LocationComposer session is simulated.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from native_street_chain import (TREE, HELPERS, BASE_COMMIT, PIN_MANIFEST, NEW, N,
    CITY, ROAD, QUERY, pin, body, exact, open_docs, resolve, load, require)

BASE=0x011b1000
SHA='26bc4d4cbc30118e1a5d671231ecd2b562f72f3b796ed5841b7d1ee3e5692d8d'

def hx(b):
    return sha256(b).hexdigest()

class NodeLeaves:
    def __init__(self, repo, modules):
        mod=load(repo/TREE/'one_road/s4_field_291.py',HELPERS['one_road/s4_field_291.py'],
                 'mf003_search_vm')
        self.VM, self.node, self.out, self.stack=mod.VM, mod.NODE, mod.OUT, mod.STACK
        self.text=pin(modules/'NaviDB.dll'/'section_0.bin', SHA)
        self.decoded={}
        self.stats=Counter()
    def make(self):
        v=self.VM(self.text)
        v.base=BASE
        return v
    def row(self, wire):
        require(len(wire)==14, 'truncated author node')
        if wire in self.decoded:
            return self.decoded[wire]
        v=self.make()
        reads=[]
        def setup(vm):
            vm.put(self.stack+0x14,pack('<I',self.node))
            vm.put(self.out,b'\xa5'*16)
        actual,_=v.run(wire, entry=0x11b136c, allowed=(0x11b136c,0x11b139c),stop_at=0x11b139e,
            abi={'r14':self.out}, allowed_extra=((0x11ba2f0,0x11ba316),(0x11ba358,0x11ba360)),
            watch=((self.node,self.node+14,'raw_node'),), observer=reads.append, setup=setup,
            output_size=16, budget=120)
        require(sorted(x['addr']-self.node for x in reads if x['kind']=='READ') == list(range(14)),
                'native wire reader did not consume each byte exactly once')
        size,child,n,key=unpack_from('<IIBB',actual)
        lo,=unpack_from('<I',v.read(self.stack+0x2c,4))
        require(v.read(self.stack+0x14,4)==pack('<I',self.node+14) and actual[10:]==b'\xa5'*6,
                'native reader cursor did not advance exactly one node or touched padding')
        q=(key,child,n,lo,size)
        require(q==N.unpack(wire), 'native CT/RT node projection disagrees with independent reader')
        self.stats['wire_decoder_calls']+=1
        self.stats['wire_decoder_steps']+=v.steps
        self.decoded[wire]=q
        return q
    def match(self, key, expected):
        v=self.make()
        # r3 comes from that child's wire decoder; r10 is the actual query byte.
        yes=key==expected
        v.run(b'',entry=0x11b1212,allowed=(0x11b1212,0x11b1216),
              abi={'r3':key,'r10':expected,'r0':0x6f},output_size=0,budget=12,
              stop_at=(0x11b1218 if yes else 0x11b11e4))
        require(v.regs()['r0']==(0 if yes else 0x6f), 'NaviDB compare branch changed')
        self.stats['native_positive_comparisons' if yes else 'native_negative_comparisons']+=1
        return yes


def scan(nodes, keys, q, lab):
    require(len(nodes) >= 14 and len(nodes)%14==0, 'trie table shape')
    n=len(nodes)//14
    i,j=0,0
    path=[]
    for _ in range(len(q)+2):
        key, first, qty, lo, span=lab.row(nodes[14*i:14*(i+1)])
        require(0 <= lo < lo+span <= len(keys), 'stock node range outside caller list')
        path.append(i)
        if not qty:
            require(span==1 and not first, 'ambiguous author trie singleton')
            return (lo if keys[lo]==q else None),len(path)
        require(i<first<=first+qty<=n,'invalid child run')
        need_byte=q[j] if j<len(q) else 0
        matched=[]
        for k in range(first,first+qty):
            candidate=lab.row(nodes[14*k:14*(k+1)])[0]
            if lab.match(candidate, need_byte):
                matched.append(k)
        if not matched:
            return None,len(path)
        require(len(matched)==1,'one query byte matched multiple siblings')
        i=matched[0]
        j+=bool(need_byte)
    raise ValueError('stock controls: recursive host tree dispatch')


def run(repo, tx, modules):
    lab=NodeLeaves(repo,modules)
    docs=open_docs(tx,repo/TREE)
    _, ct=body(docs['CT'],20,14)
    _, cl=body(docs['CL'],19,CITY.size)
    _, rt=body(docs['RT'],22)
    _, rl=body(docs['RL'],21,ROAD.size)
    cities=list(CITY.iter_unpack(cl))
    cases=[]
    for city,street,expected in (*QUERY,(b'PISOCHYN',b'KOSMICHNA',None),
                                      (b'NOT A CITY',b'KOSMICHNA',None)):
        ci, cd=scan(ct,[exact(x[1]) for x in cities],city,lab)
        if ci is None:
            k,sd=None,None
        else:
            _,_,off=cities[ci]
            lo,hi,n=unpack_from('<III',rt,off)
            group=list(ROAD.iter_unpack(rl[ROAD.size*lo:ROAD.size*(hi+1)]))
            require(n>0 and group,'empty RT/RL group')
            line,sd=scan(rt[off+12:off+12+14*n],[exact(x[1]) for x in group],street,lab)
            k=group[line][0] if line is not None else None
        oracle,desc=resolve(docs,city,street)
        require(k==expected==oracle,'native-node-assisted lookup disagrees with independent lookup')
        cases.append(dict(city=city.decode(),street=street.decode(),rd=k,
                          native_checked_city_path_rows=cd,native_checked_road_path_rows=sd))
    return dict(scope='raw exact authored CT/RT native parser and exact-byte comparator, host traversal',
                base_commit=BASE_COMMIT, source_mp0_sha256=NEW,
                baseline_manifest_sha256=PIN_MANIFEST, navidb_text_sha256=SHA,
                logical_ct_sha256=hx(docs['CT']),logical_rt_sha256=hx(docs['RT']),
                cases=cases, actual_calls=dict(lab.stats), live_search=False,
                real_file_provider=False, release='NO_GO')

if __name__=='__main__':
    import pypcode
    if pypcode.__version__!='3.3.3' or sys.version_info[:2]!=(3,12) or sys.flags.optimize:
        raise SystemExit('Use Python 3.12 without -O and PyPcode 3.3.3')
    p=ArgumentParser(description=__doc__)
    for x in ('repo','frozen_transaction','modules'):
        p.add_argument(x,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.repo,a.frozen_transaction,a.modules),indent=2,sort_keys=True))
