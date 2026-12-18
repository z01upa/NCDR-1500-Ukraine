"""A/B: stock GFX cold factory slice without and with stock DDRAW mapped."""
import hashlib
import json
from pathlib import Path
import sys

def run(known, recovered, vm_dir):
    def sha(x): return hashlib.sha256(x).hexdigest()
    if sha((vm_dir/'s4_field_291.py').read_bytes())!='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':
        raise ValueError('unknown harness')
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM
    targets=(
        (known/'GFX.dll', ('128d2c12121044a6f6c96d015175dc1c8585676ae415bc998db5ff407d18bcaa',
         'c6b87f44d2d666eb5d169e8ca5ca096fe6f2d485dd665210915105ee0caafbf5',
         'f8d366426d8a0cf7e00de572c8c9860f88a551ff4e5de685eadd7412cd7d11ca',
         'fa7d8e7a8e13c843487aec632fac9613f7f26153845ee6d6760266b0ab7301f9',
         'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
         '59237e88fb3c1edb741d4d787d45ac7c325ea5c1257eae6dc1cb1dd905a3cf8e')),
        (recovered/'ddraw.dll', ('a258d055fb41b60aace31a8e7441d9ed3827878faa2167c2e9b23edd0ff83907',
         '17d9a0e8cbe831a73fe6765098679aeb9d8812b910bae6679824338a2ad03611',
         'a2655778ab33a18389d677767cdfc87a7f4eed27dfb30640ed280832f110e5ce')),
    )
    data=[]
    for where,pins in targets:
        sd=json.loads((where/'module.json').read_text())['sections']
        group=[]
        for i,pin in enumerate(pins):
            row=sd[i]
            raw=(where/f'section_{i}.bin').read_bytes()
            if sha(raw)!=pin: raise ValueError('unknown module section')
            group.append((row['runtime_va']-0x2000000,raw.ljust(row['virtual_size'],b'\0'),row['executable']))
        data.append(group)
    results=[]
    for included,expected in [(False,'01cb5458'),(True,'00000000')]:
        blocks=data[0]+(data[1] if included else [])
        visited=[]
        class Cold(VM):
            def read(self,a,n):
                if n==2 and self.pc==a: visited.append(a)
                for base,raw,_ in blocks:
                    if base<=a<=base+len(raw)-n:
                        return bytes(self.mem.get(i,raw[i-base]) for i in range(a,a+n))
                return super().read(a,n)
        v=Cold(blocks[0][1])
        v.base=blocks[0][0]
        code=[(a,a+len(b)-2) for a,b,ex in blocks if ex]
        try:
            v.run(b'',entry=0x137dcfc,allowed=code[0],allowed_extra=tuple(code[1:]),budget=200)
        except ValueError as exc:
            if str(exc)!=f'external control transfer {expected}': raise
        else: raise ValueError('expected cold boundary')
        if included:
            assert 0x1cb5458 in visited and 0x1cb5492 in visited
            assert int.from_bytes(v.read(0x1cbc258,4),'little')==0
        results.append(dict(ddraw_mapped=included,steps=v.steps,directdrawcreate_executed=0x1cb5458 in visited,
                            last_call=hex(0x1cb5492 if included else 0x138bbd8),stop='0x'+expected))
    ce_pins=(
        ('coredll.dll',known,('9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f',
         '9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd',
         'eca6e42cb69ab3705874b6d84bcef949c0fb739e54f8e0529492d49332e4c465',
         'c9dcc1a0f3f889d9c46a970b27bf280ba39edfc0f358911429d77c78d6d15a72')),
        ('ddstub.dll',recovered,('7f4da3ce841426e310190fc3807f372e76b89d7bb48a1c5882bfd5a96b6cc81c',
         '37d607dfd4d2065524fcc2961c6873a66ad24f4385897cafadec6b6f9c6c93bb',
         '92134a35b1d8c997a38a72153e71ec623ea217aede1b3dce8491df703fca1320')),
    )
    blocks=data[0]+data[1]
    for name,root,pins in ce_pins:
        where=root/name
        sd=json.loads((where/'module.json').read_bytes())['sections']
        for i,pin in enumerate(pins):
            raw=(where/f'section_{i}.bin').read_bytes()
            if sha(raw)!=pin: raise ValueError('unknown CE section')
            meta=sd[i]
            blocks.append((meta['runtime_va']-0x2000000,raw.ljust(meta['virtual_size'],b'\0'),meta['executable']))
    calls=[]
    for entry in (0x1cb2838,0x1c614c8):
        v=Cold(blocks[0][1])
        v.base=blocks[0][0]
        visited.clear()
        code=[(a,a+len(b)-2) for a,b,ex in blocks if ex]
        try:
            v.run(b'',entry=entry,abi={'r4':0,'r5':1,'r6':0},allowed=code[0],
                  allowed_extra=tuple(code[1:]),budget=1000)
        except ValueError as exc:
            err=str(exc)
            if not (err.startswith('unmapped operand') or err.startswith('external control transfer')): raise
        else: raise ValueError('unexpected completed attach')
        calls.append(dict(entry=hex(entry),steps=v.steps,halt=err))
    return dict(probes=results, process_attach_slices=calls,
                scope='cold_factory_slices_no_runtime_or_surface', engine_draw=False)
if __name__=='__main__':
    print(json.dumps(run(*(Path(a) for a in sys.argv[1:])),sort_keys=True))
