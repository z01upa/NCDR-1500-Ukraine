"""Read-only isolated H20 controls. No modeled service replies or fake handles."""
import hashlib,json,struct,sys
from pathlib import Path
PINS={
'NavigationRem.dll':'662590387cb12b227d07088346b95994de05d533ca715f1d5f86f2522f5d2266',
'coredll.dll':'b0e28875b5d0460949fb244ae668df3e0ef5951273d65aaa77b561d8c935b92e',
'RM_Handler.dll':'1db90189886a0323c11402ce8ab068193cd356fded2eff7650dacb7fdcf99efb',
'MemMgr.dll':'1071bd10a3dbabf4751bb069878a1ae5eab345f30f86645e2e7297c90b15b65f',
'MTL.dll':'729887f133d3d4c85b31ac50e489f5e5904f078249e25b18f20ef56be2816d14',
'mfcce212.dll':'f8c33005e73d3406e05268c87a8b42cba9291abe4ee3b22df7c1870e6fb6b2c5',
'Traceable.dll':'ea78acdec0bc0e2956d1f6a0508dc8905d63358a50a1d7bf8a0bb66de99d991f',
'ole32.dll':'6c812de1e77ce3109ec9511fff3d355b312cf492b96473da2bf509f2345c83bc',
'FACT.dll':'e794762a40b84823b44868f9724965b4041a036204e189f62b9f08416af76041'}

def run(root,vm_dir,original):
    sha=lambda b:hashlib.sha256(b).hexdigest()
    if sha((vm_dir/'s4_field_291.py').read_bytes())!='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':
        raise ValueError('interpreter revision')
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM, OUT, STACK
    def mapped(names):
        blocks=[]
        for name in names:
            d=root/name;meta=(d/'module.json').read_bytes()
            if sha(meta)!=PINS[name]:raise ValueError('mapping manifest revision')
            for row in json.loads(meta)['sections']:
                data=(d/f"section_{row['index']}.bin").read_bytes()
                if sha(data)!=row['sha256']:raise ValueError('module section revision')
                blocks.append((row['runtime_va']-0x2000000,data.ljust(row['virtual_size'],b'\0'),row['executable']))
        class Cold(VM):
            def read(self,a,n):
                for base,raw,_ in blocks:
                    if base<=a<=base+len(raw)-n:
                        return bytes(self.mem.get(i,raw[i-base]) for i in range(a,a+n))
                return super().read(a,n)
        v=Cold(blocks[0][1]);v.base=blocks[0][0]
        return v,tuple((a,a+len(b)-2) for a,b,ex in blocks if ex)
    def probe(names,entry,abi,setup=None,stop=None,expected_error=None):
        v,code=mapped(names)
        try:
            v.run(b'',entry=entry,abi=abi,setup=setup,allowed=code[0],allowed_extra=code[1:],
                  **({'stop_at':stop} if stop else {}),budget=1200)
        except ValueError as ex:
            if str(ex)!=expected_error:raise
        else:
            if expected_error:raise ValueError('expected boundary absent')
        return v,dict(entry=hex(entry),steps=v.steps,stop=expected_error or (hex(stop) if stop else 'return'),
                      mapped=list(names))
    nav=('NavigationRem.dll','coredll.dll')
    stream=0x16000000
    def inner(v):
        v.put(stream,bytes(0x20)+struct.pack('<III',0x1053ea8,0,0))
        v.put(STACK+0x10,struct.pack('<I',stream))
    v,real_inner=probe(nav,0x10ace64,dict(r4=9,r5=5,r6=0x10dac70,r7=0x10dbc70),inner,
                     expected_error='external control transfer fffffde7')
    assert v.steps==52 and v.regs()['PR']==0xffc760 and v.regs()['r5']==28
    real_inner.update(size=28,alloc_returned=False)
    def outer_setup(v):
        v.put(stream,bytes(56))
        v.put(stream+0x100,b'2.1\0')
    outer=dict(r4=stream,r5=15,r6=0x10c703c,r7=56)
    v,real_outer=probe(nav,0x10841c0,outer,outer_setup,stop=0x1084210)
    assert (v.regs()['r5'],v.regs()['r6'])==(1,24)
    real_outer.update(size=24,alloc_called=False)
    for override,ret in [({'r4':0},-2),({'r7':55},-6),({'r6':stream+0x100},-6)]:
        v,row=probe(nav,0x10841c0,outer|override,outer_setup)
        assert v.regs()['r0']==ret&0xffffffff
        real_outer.setdefault('negative',[]).append(dict(args=override,result=ret,steps=v.steps))
    mp=original.read_bytes()
    if sha(mp)!='5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a':
        raise ValueError('MP0 revision')
    off,logical,stored=struct.unpack_from('<IHH',mp,130)
    v,raw=probe(nav,0x101e4bc,dict(r4=0,r5=32,r6=OUT,r7=stored),
      lambda v:v.put(STACK+0x10,struct.pack('<I',off)),
      expected_error='unmapped operand 00005808/4 at 00ffc68a')
    assert v.steps==32
    raw.update(parcel=0,offset=off,logical=logical,requested=stored,file_bytes_read=False)
    rm=('RM_Handler.dll','MemMgr.dll','MTL.dll','mfcce212.dll','Traceable.dll','coredll.dll','ole32.dll','FACT.dll')
    _,attach=probe(rm,0xe15e00,dict(r4=0,r5=1,r6=0),expected_error='external control transfer fffffde3')
    _,mem=probe(rm,0x1264348,dict(r4=0,r5=1,r6=0),expected_error='external control transfer fffffd65')
    return dict(outer=real_outer,inner=real_inner,raw_file=raw,rm_attach=attach,memmgr_attach=mem,
                scope='isolated_original_slices_cold_not_live_services')

if __name__=='__main__':print(json.dumps(run(*(Path(p) for p in sys.argv[1:])),sort_keys=True))
