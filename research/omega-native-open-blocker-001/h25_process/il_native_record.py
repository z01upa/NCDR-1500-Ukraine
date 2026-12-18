"""Unchanged explicit IL-record projection on actual pinned original rows, no provider."""
import argparse,json,struct,sys
from hashlib import sha256
from pathlib import Path
from il_selection_controls import PINS,logical,pin

VM_SHA='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
MODULES={
 (0xfd1000,'NavigationRem.dll','section_0.bin'):'91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9',
 (0x10d7000,'NavigationRem.dll','section_2.bin'):'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3',
 (0x1fa1000,'coredll.dll','section_0.bin'):'9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f',
}
U=struct.unpack_from
def run(modules,vm_file,db,controls):
    import importlib.util
    pin(vm_file,VM_SHA)
    spec=importlib.util.spec_from_file_location('exact_h24_vm',vm_file)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    data={addr:pin(modules/d/f,w) for (addr,d,f),w in MODULES.items()}
    class Native(module.VM):
        def read(self,a,n):
            for addr,b in data.items():
                if addr<=a<=addr+len(b)-n:
                    return b[a-addr:a-addr+n]
            return super().read(a,n)
    def leaf(wire):
        # Actual following stream bytes and caller-owned output, not provider state.
        vm=Native(data[0xfd1000]); vm.base=0xfd1000
        out,_=vm.run(wire,entry=0x1002420,abi={'r4':module.OUT,'r5':module.NODE},
                     allowed=(0x1002404,0x10024dc),allowed_extra=((0xff8868,0xff886e),
                        (0x101f670,0x101f6b8),(0x1fcd0a4,0x1fcd102),(0x1fcd170,0x1fcd1a4)),
                     budget=1500,output_size=60)
        return out,vm.regs()['r0'],vm.steps
    iop,=db.glob('*.IOF'); ilp,=db.glob('*.IL')
    edition=iop.stem
    pins=PINS[edition]
    iof,il=logical(pin(iop,pins[2])),logical(pin(ilp,pins[3]))
    out=[]
    jobs={}
    for c in controls['same_arms_controls'].values():
        p,h,o,t,u=c['indices']
        jobs[o,t]=(p<<12)|h
    for c in controls['directed_reverse_different_head_sample'][:1]:
        jobs[c['owner'],c['target']]=c['forward']
        jobs[c['target'],c['owner']]=c['reverse']
    for (o,target),expected in sorted(jobs.items()):
        p,n=U('<IH',iof,94+6*o)
        assert p>=94 and 2<=n<0x8000
        for j in range(n):
            t,key=U('<II',il,p); end=il.index(0,p+11)
            if t==target: break
            p=end+1
        else: raise ValueError('selected target absent')
        assert key==expected and 0<len(il[p+11:end])<=45
        native,consumed,steps=leaf(il[p:p+60])
        assert (U('<I',native)[0],U('<I',native,56)[0],native[7:7+end-(p+11)])==(t,key,il[p+11:end])
        assert native[7+end-(p+11)]==0 and consumed==end+1-p
        out.append(dict(owner=o,target=t,key=key,wire_bytes=consumed,stock_steps=steps,
                        label_sha256=sha256(il[p+11:end]).hexdigest()))
    return dict(region=edition,operation='stock 1002420 explicit wire record -> RAM target +0; NUL-terminated label +7; packed head +56; consumed bytes',
           authentic_record_projection=out,live_provider=False,author_membership=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('modules',type=Path);p.add_argument('vm',type=Path)
    p.add_argument('controls',type=Path);p.add_argument('databases',nargs='+',type=Path);a=p.parse_args()
    controls={d['region']:d for d in json.loads(a.controls.read_text())}
    print(json.dumps([run(a.modules,a.vm,db,controls[next(db.glob('*.IOF')).stem]) for db in a.databases],sort_keys=True,indent=2))
