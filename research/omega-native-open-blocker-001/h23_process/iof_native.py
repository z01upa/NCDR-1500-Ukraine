"""OEM IOF and suppression-matrix leaf controls without live file/device state."""
from collections import Counter
import hashlib,json,struct,sys
from pathlib import Path
from ncdr_mac.zip1 import read_index,iter_decoded_blocks
from s4_field_291 import VM,NODE,OUT
PINS={
 'NavigationRem.dll':'662590387cb12b227d07088346b95994de05d533ca715f1d5f86f2522f5d2266',
 'coredll.dll':'b0e28875b5d0460949fb244ae668df3e0ef5951273d65aaa77b561d8c935b92e',
 'BNLZ.IOF':'2b1bfde85afd2140071e0802c47538e3aa1551a161cca444d8e9d79fa8efcd1b',
 'CEZ.IOF':'f12e40f97d546030305407a32945ebc0e803e1bfaa2f0175c0d6940b59ad80d7',
 'SCZ.IOF':'e7ccc87e80aa8619ae8ace1e9cc6688b8aee53d5dbb3a10545987c926df5544d',
}
SAMPLES={'BNLZ.IOF':(0,41505,357923,357935,357959),'CEZ.IOF':(0,31699),'SCZ.IOF':(0,102334)}
def sha(b): return hashlib.sha256(b).hexdigest()
def run(base,paths):
    import s4_field_291
    assert sha(Path(s4_field_291.__file__).read_bytes())=='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
    bs={}
    for name in ('NavigationRem.dll','coredll.dll'):
        d=base/name; meta=(d/'module.json').read_bytes(); assert sha(meta)==PINS[name]
        for r in json.loads(meta)['sections']:
            b=(d/f"section_{r['index']}.bin").read_bytes(); assert sha(b)==r['sha256']
            bs[r['runtime_va']-0x2000000]=b.ljust(r['virtual_size'],b'\0')
    class Native(VM):
        def read(self,a,n):
            for loc,b in bs.items():
                if loc<=a<=loc+len(b)-n:
                    return bytes(self.mem.get(a+i,x) for i,x in enumerate(b[a-loc:a-loc+n]))
            return super().read(a,n)
    def vm():
        v=Native(bs[0xfd1000]);v.base=0xfd1000
        return v
    callbacks=((0xff87d8,0xff87de),(0x1fa1000,0x1fe05d8))
    v=vm(); v.run(b'',entry=0x1002af8,allowed=(0x1002af8,0x1002b78),
                  allowed_extra=callbacks,budget=2500)
    matrix=v.read(0x10dd060,121); assert v.steps==496
    assert sha(matrix)=='30eb65104968bfa7207561f81806a4617a735599ca174fa83545bd3039757395'
    receipt={}
    assert sorted(p.name for p in paths)==sorted(SAMPLES)
    for p in paths:
        assert sha(p.read_bytes())==PINS[p.name]
        with p.open('rb') as f:
            ix=read_index(f,max_file_bytes=256<<20)
            data=b''.join(b for _,b in iter_decoded_blocks(f,ix,page_profile='native_equal_size_stored'))
        ct=Counter()
        for off,w in struct.iter_unpack('<IH',data[94:]):
            ct['implicit' if w&0x8000 else 'explicit']+=1
            ct['bit14']+=bool(w&0x4000)
            ct['pointer_mode_conflicts']+=bool(off)==bool(w&0x8000)
        assert not ct['bit14'] and not ct['pointer_mode_conflicts']
        cases=[]
        for i in SAMPLES[p.name]:
            raw=data[94+6*i:100+6*i]; off,w=struct.unpack('<IH',raw)
            v=vm();out,_=v.run(raw,entry=0x1001978,abi={'r4':NODE,'r5':OUT},allowed=(0x1001978,0x1001a56),
                               allowed_extra=callbacks,budget=600)
            result=struct.unpack_from('<III',out)
            assert v.read(0x113f4d0,4)==bytes(4)
            assert (result,v.steps)==(((1,w&0x3fff,0),105) if w&0x8000 else ((0,w&0x7fff,off),107))
            cases.append(dict(owner=i,wire=[off,w],projection=result,steps=v.steps))
        receipt[p.name]=dict(census=dict(ct),cases=cases,sha256=PINS[p.name])
    return dict(scope='OEM classification and attribute matrix only; not registered or enumerated',
                matrix_sha256=sha(matrix),matrix_rows=[''.join(str(x) for x in matrix[i:i+11]) for i in range(0,121,11)],
                sources=receipt)
if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1]),[Path(x) for x in sys.argv[2:]]),sort_keys=True))
