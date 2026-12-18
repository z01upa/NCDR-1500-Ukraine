"""Recover original DDI and observe cold DDSTUB-load and HAL-init boundaries."""
import hashlib,json,runpy,sys
from pathlib import Path

def run(decoded, extractor, core, vm_dir, output):
    def sha(b): return hashlib.sha256(b).hexdigest()
    if sha(extractor.read_bytes())!='90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b' or sha((vm_dir/'s4_field_291.py').read_bytes())!='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':
        raise ValueError('tools revision')
    api=runpy.run_path(str(extractor))
    im=api['Image'](decoded)
    if sha(im.b)!='ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906':
        raise ValueError('wrong ROM')
    toc=next(t for t in im.meta['rom_candidates'] if t['romhdr_va']==0x8d2f66cc)
    [ddi]=[mod for mod in toc['modules'] if mod['name']=='ddi.dll']
    rec=api['recover'](im, ddi, output)
    assert [s['status'] for s in rec['sections']]==['recovered']*5
    assert {x['name']:x['runtime_va']-0x2000000 for x in rec['exports'] if x['name'] in ('HALInit','DrvEnableDriver')}=={'HALInit':0x9698f8,'DrvEnableDriver':0x962160}
    c=json.loads((core/'module.json').read_bytes())
    core_pins=('9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f',
        '9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd',
        'eca6e42cb69ab3705874b6d84bcef949c0fb739e54f8e0529492d49332e4c465',
        'c9dcc1a0f3f889d9c46a970b27bf280ba39edfc0f358911429d77c78d6d15a72')
    blocks=[]
    for folder,meta in [(output,rec),(core,c)]:
        for j,s in enumerate(meta['sections']):
            raw=(folder/f'section_{j}.bin').read_bytes()
            if sha(raw)!=(core_pins[j] if folder==core else s['sha256']):
                raise ValueError('module section changed')
            blocks.append((s['runtime_va']-0x2000000,raw.ljust(s['virtual_size'],b'\0'),s['executable']))
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM, OUT
    class Cold(VM):
        def read(self,a,n):
            for base, raw, _ in blocks:
                if base<=a<=base+len(raw)-n:
                    return bytes(self.mem.get(i,raw[i-base]) for i in range(a,a+n))
            return super().read(a,n)
    code=[(a,a+len(raw)-2) for a,raw,ex in blocks if ex]
    probes=[]
    for name,entry,stop in [('load_ddstub',0x968368,'external control transfer fffffdf1'),
                            ('HALInit',0x9698f8,'unmapped operand 00005808/4 at 01fa9a04')]:
        v=Cold(blocks[0][1]);v.base=blocks[0][0]
        try: v.run(b'',entry=entry,abi={'r4':OUT,'r5':0,'r6':0},allowed=code[0],
                   allowed_extra=tuple(code[1:]),budget=256,output_size=512)
        except ValueError as e:
            if str(e)!=stop: raise
        else: raise ValueError('unexpected completed cold routine')
        if entry==0x968368:
            r=v.regs()
            assert r['PR']==0x96839a
            assert v.read(r['r4'],22).decode('utf-16le').upper()=='DDSTUB.DLL\0'
        probes.append(dict(name=name,entry=hex(entry),stop_pc=hex(v.pc),steps=v.steps,halt=stop))
    return dict(scope='original_slices_no_system_results_substituted',ddi_toc_index=ddi['index'],probes=probes)

if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True))
