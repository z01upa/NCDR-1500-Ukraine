"""Unmodified NaviDB bounded PDX primary search and city-filter controls.

The host supplies exact original index/row bytes after a *nonexecuted* file-read
boundary. No real file reader, stub or status is executed. Branch gates, BE32
reads and row counters are stock instructions. This is not a PDX menu or live
provider.
"""
from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from pdx_primary_mf5 import (TREE, IDX, corpus, cstr, hx, parse_references,
                             pin, require, compile_primary, TARGET)

VM_SHA = '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
TEXT_SHA = '26bc4d4cbc30118e1a5d671231ecd2b562f72f3b796ed5841b7d1ee3e5692d8d'
TEXT = 0x11B1000
NEXT = 0x11BC268
EQUAL = 0x11BC2B6
EXACT_MISS = 0x11BC2D4
RANGE = 0x11BC2F8
BE_GET = (0x11BA318,0x11BA33C)


class NativePDX:
    def __init__(self, repo, mod):
        pin(repo/TREE/'one_road/s4_field_291.py',VM_SHA)
        spec=spec_from_file_location('mf5_pdx_vm',repo/TREE/'one_road/s4_field_291.py')
        vm=module_from_spec(spec)
        spec.loader.exec_module(vm)
        code=pin(mod/'NaviDB.dll/section_0.bin',TEXT_SHA).read_bytes()
        self.v=vm.VM(code)
        self.v.base=TEXT
        self.nodes,self.out,self.args,self.stack=vm.NODE,vm.OUT,vm.ARGS,vm.STACK

    def step(self, wire, q, mode, i, lo, hi, count):
        # Enter at stock post-read decoder with a real 12-byte index item,
        # not the regular file reader or its return code.
        k,n,ofs=IDX.unpack(wire)
        if k==q:
            stop=EQUAL
        elif lo>=hi and mode in (1,3):
            stop=EXACT_MISS
        elif lo>=hi and k<=q:
            stop=RANGE
        else:
            stop=NEXT
        def setup(v):
            v.put(self.args,wire)
            v.put(self.args+0x38,pack('<III',q,count,mode))
        events=[]
        self.v.run(b'',entry=0x11BC2A4,stop_at=stop,setup=setup,
                   abi={'r14':self.args,'r8':i,'r9':hi,'r10':lo},
                   allowed=(0x11BC2A4,0x11BC328),allowed_extra=(BE_GET,),
                   watch=((self.args,self.args+12,'original-directory-record'),),
                   observer=events.append,budget=100,output_size=0)
        rd=[e['addr']-self.args for e in events if e['kind']=='READ']
        require(rd==list(range(4)), 'stock comparator did not consume exactly the first BE32 word')
        regs=self.v.regs()
        require(regs['r4']==k,
                'stock decoded comparison key not observed')
        return stop,regs['r10'],regs['r9'],self.v.steps

    def project(self,wire,j):
        # Independent projection after the selector/logging branch. It does
        # not execute a successful read or diagnostic return.
        out_i=self.out+16
        def setup(v):
            v.put(self.args,wire)
            v.put(self.args+0x44,pack('<I',out_i))
        r,_=self.v.run(b'',entry=0x11BC32C,stop_at=0x11BC354,setup=setup,
                   abi={'r13':self.out,'r14':self.args,'r8':j},
                   allowed=(0x11BC32C,0x11BC352),allowed_extra=(BE_GET,),
                   budget=140,output_size=20)
        require(unpack_from('<3I',r)==IDX.unpack(wire) and
                unpack_from('<I',r,16)[0]==j,'stock projection mismatch')
        return self.v.steps

    def find(self, directory, q, mode):
        keys=[x[0] for x in directory]
        require(keys and keys[0]<=q<=keys[-1] and keys==sorted(set(keys)),
                'restrict control queries to the observed directory interval')
        count=len(keys)
        lo,hi=0,count-1
        p=Counter()
        for _ in range(96):
            j=(lo+hi)//2
            require(0<=j<count,'file-read offset would be outside selected bounded controls')
            wire=IDX.pack(*directory[j])
            stop,lo,hi,steps=self.step(wire,q,mode,j,lo,hi,count)
            p['actual_comparator_calls']+=1
            p['actual_comparator_steps']+=steps
            if stop==NEXT:
                continue
            if stop==EXACT_MISS:
                require(mode==1 and q not in keys,'unexpected exact miss')
                return None,dict(p,negative_branch=hex(stop))
            expected=bisect_right(keys,q)-1 if mode==2 else keys.index(q)
            require(j==expected,'bounded stock selector differs from independent predecessor/exact model')
            require((q==keys[j])==(stop==EQUAL),'unexpected exact/range control branch')
            steps=self.project(wire,j)
            return j,dict(p,selection_branch=hex(stop),projection_steps=steps)
        raise ValueError('native search iteration budget')

    def row_city_decode(self, row):
        # Skip exactly the two bounded original C strings on the host.
        # Native endian conversion reads both words of the ORIGINAL wire.
        _,p=cstr(row.wire,0,len(row.wire))
        _,p=cstr(row.wire,p,len(row.wire))
        wire=row.wire[p:p+8]
        ev=[]
        r,_=self.v.run(wire,entry=0x11BC5D8,stop_at=0x11BC5FE,
                abi={'r14':self.nodes-4,'r8':self.out},output_size=0x68,
                allowed=(0x11BC5D8,0x11BC5FC),allowed_extra=(BE_GET,),
                watch=((self.nodes,self.nodes+8,'original-number-and-city-words'),),
                observer=ev.append,budget=70)
        require([e['addr']-self.nodes for e in ev if e['kind']=='READ']==list(range(8)),
                'the row decoder did not read exactly the two BE words')
        x,k=unpack_from('<II',r,0x60)
        require((x,k)==unpack_from('>II',wire) and k==row.city,'native row city ownership differs')
        return r,k,self.v.steps

    def row_filter(self, source, city, q, mode, total, matched):
        # The real row projection feeds the post-read branch, without
        # pretending previous GetPOI/heap/cache/system operations ran.
        counter=self.args+0x40
        def setup(v):
            v.put(self.args,pack('<I',q))
            v.put(self.args+0x10,pack('<I',mode))
            v.put(self.args+0x24,pack('<I',total))
            v.put(counter,pack('<I',matched))
            v.put(self.out,source)
        self.v.run(b'',entry=0x11BB7F6,stop_at=0x11BB816,setup=setup,
                abi={'r8':self.args,'r11':counter,'r12':self.out},
                allowed=(0x11BB7F6,0x11BB814),output_size=0,budget=35)
        d=mode==2 and city!=q
        actual=(unpack_from('<I', self.v.read(self.args+0x24,4))[0],
                unpack_from('<I', self.v.read(counter,4))[0])
        require(actual==(total-d,matched+int(not d)),'native mode2 row guard differs')
        return (*actual,self.v.steps)

    def case(self, cat, q, expected, tag):
        j,p=self.find(cat.entries,q,cat.mode)
        if j is None:
            require(expected==0 and cat.mode==1,'unexpected mode1 result')
            return {'kind':tag,'mode':cat.mode,'category':cat.code,
                    'rows_in_candidate':0,'exact_city_rows_selected':0,**p}
        n=cat.entries[j][1]
        begin=sum(row[1] for row in cat.entries[:j])
        seq=cat.wire_rows[begin:begin+n]
        total,match=n,0
        decoder_steps=filter_steps=0
        for row in seq:
            out,k,st=self.row_city_decode(row)
            decoder_steps+=st
            total,match,st=self.row_filter(out,k,q,cat.mode,total,match)
            filter_steps+=st
        require(total==match==expected and match==sum(x.city==q for x in seq),
                'stock candidate count does not match exact row membership')
        return {'kind':tag,'mode':cat.mode,'category':cat.code,
                'query_equals_bucket_key':cat.entries[j][0]==q,
                'rows_in_candidate':n,'exact_city_rows_selected':match,
                'decoded_row_calls':n,'actual_row_decode_steps':decoder_steps,
                'actual_row_filter_steps':filter_steps,**p}

    def controls(self,i,cats,cty_count):
        # Select by an ordinal predicate, not by hand-labeled matching bytes.
        # Never publish labels, ordinal values, coordinates or whole wire rows.
        verified=[]
        m1=[c for c in cats if c.mode==1 and 3<=len(c.entries)]
        c=next(c for c in m1 if any(b[0]-a[0]>1 for a,b in zip(c.entries,c.entries[1:])))
        a,b=next((a,b) for a,b in zip(c.entries,c.entries[1:]) if b[0]-a[0]>1)
        verified.append(self.case(c,a[0],a[1],'mode1_exact_key'))
        verified.append(self.case(c,a[0]+1,0,'mode1_missing_key_between_original_keys'))
        m2=[c for c in cats if c.mode==2 and 3<=len(c.entries)]
        for c in m2:
            found=False
            for idx,(ref,nxt) in enumerate(zip(c.city_runs,c.city_runs[1:])):
                ords=dict(ref)
                key=ref[0][0]
                hi=nxt[0][0]
                gap=next((x for x in range(key+1,hi) if x not in ords),None)
                if len(ref)>1 and gap is not None and len(ords)<=128 and sum(ords.values())<=200:
                    q,qty=ref[1]
                    require(q<cty_count and gap<cty_count,'only valid stock city queries')
                    # Independently rebuild the EXACT original directory from
                    # the newly inferred mode2 policy and insist on equivalence.
                    d,_,bk=compile_primary(c.mode,c.wire_rows,start_offset=c.entries[0][2])
                    require(tuple(IDX.iter_unpack(d))==c.entries, 'new policy and real chooser input differ')
                    verified.append(self.case(c,q,qty,'mode2_nonkey_city_in_original_bucket'))
                    verified.append(self.case(c,gap,0,'mode2_missing_city_in_candidate_bucket'))
                    found=True
                    break
            if found:
                break
        require(len(verified)==4,'a required native control remained unavailable')
        return dict(controls=verified,
                    native_scope='NaviDB post-read key decode + search branch windows and exact row-ordinal filter',
                    full_FindBlock_completed=False,provider_opened=False,no_faked_native_calls=True)


if __name__=='__main__':
    import pypcode
    require(pypcode.__version__=='3.3.3' and sys.version_info[:2]==(3,12) and not sys.flags.optimize,
            'use Python 3.12 and pinned PyPcode 3.3.3 without -O')
    a=ArgumentParser(description=__doc__)
    a.add_argument('repo',type=Path)
    a.add_argument('modules',type=Path)
    a.add_argument('original',nargs='+',metavar='ID=ISO')
    args=a.parse_args()
    n=NativePDX(args.repo,args.modules)
    out=corpus(args.repo,parse_references(args.original),n.controls)
    out.update(navidb_text_sha256=TEXT_SHA,vm_sha256=VM_SHA)
    print(json.dumps(out,sort_keys=True,indent=2))
