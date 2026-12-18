"""Cold stock process/MMU boundaries, using the H18/H19 checkpoint; no CE emulation."""
import hashlib, sys, pathlib, json, importlib.metadata, struct

sha=lambda b:hashlib.sha256(b).hexdigest()
ROM, vmroot, support=map(pathlib.Path,sys.argv[1:4])
vmhash=sha((vmroot/'s4_field_291.py').read_bytes()); helperhash=sha((support/'tools/ncdr228_checkpoint.py').read_bytes())
assert vmhash=='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
assert helperhash=='0cd04408f7c6eef13bb7c01e7ed3914186981ad7154238f1f547c507a60cd1fd'
sys.path[:0]=[str(vmroot.resolve()),str(support.resolve())]
import s4_field_291 as engine
from tools import ncdr228_checkpoint as checkpoint
assert sha(pathlib.Path(engine.__file__).read_bytes())==vmhash
assert sha(pathlib.Path(checkpoint.__file__).read_bytes())==helperhash
PIN={'nk.exe':'ff5d38464459792fda08ea3a7dc128316758823a90412abe13a7dcb0ddfefcf1','coredll.dll':'9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'}

def probe(module,entry,split,abi,expected,steps):
    p=ROM/module; mh=(p/'module.json').read_bytes(); conf=json.loads(mh)
    stock=(p/'section_0.bin').read_bytes(); assert sha(stock)==PIN[module]
    base=conf['link_base']+conf['sections'][0]['rva'] if module!='nk.exe' else conf['sections'][0]['runtime_va']
    mapped=[]
    if module=='coredll.dll':
        for h in conf['sections'][1:]:
            dt=(p/f"section_{h['index']}.bin").read_bytes(); assert sha(dt)==h['sha256']
            mapped.append((h['runtime_va']-0x2000000,dt.ljust(h['virtual_size'],bytes(1))))
    def setup(v):
        for a,b in mapped: v.put(a,b)
    manifest={'runner':sha(pathlib.Path(__file__).read_bytes()),'vm':vmhash,'checkpoint':helperhash,'metadata':sha(mh),'stock':[base,len(stock),sha(stock)],'pypcode':importlib.metadata.version('pypcode'),'external_maps':[[a,len(b),sha(b)] for a,b in mapped],'abi':abi,'allowed_pc':[base,base+len(stock)-8],'hooks':False,'mmio':False,'entry':entry,'capture':split,'budget':80,'stop':engine.SENTINEL,'output_size':0}
    caps=[]
    def single(pack=None):
        v=engine.VM(stock); v.base=base
        opts={'allowed':tuple(manifest['allowed_pc']),'output_size':0,'stop_at':engine.SENTINEL}
        if pack is None:
            opts.update(entry=entry,abi=abi,setup=setup,budget=manifest['budget'],checkpoint_at=(split,),checkpoint_observer=caps.append)
        else:
            assert pack['configuration']==manifest
            opts.update(resume=pack['state'],budget=manifest['budget']-pack['state']['payload']['steps'])
        try: v.run(b'',**opts)
        except ValueError as ex:
            assert str(ex)==expected and v.steps==steps, (str(ex),v.steps)
            return (str(ex),v.steps,v.pc,v.reg,v.mem,v.unique,v.regs())
        raise AssertionError('boundary unexpectedly passed')
    original=single(); assert len(caps)==1
    pack=json.loads(json.dumps({'configuration':manifest,'state':caps[0]}))
    assert original==single(pack)
    return {'module':module,'entry':entry,'checkpoint':split,'captured_steps':caps[0]['payload']['steps'],'boundary':expected,'steps':steps,'r0':original[-1]['r0'],'r1':original[-1]['r1'],'r3':original[-1]['r3'],'r4':original[-1]['r4'],'resume_equal':True,'manifest':manifest}

n=(ROM/'nk.exe'/'section_0.bin').read_bytes(); assert sha(n)==PIN['nk.exe']
def nk(addr, fmt='I'): return struct.unpack_from('<'+fmt,n,addr-0x11000)[0]
pte_lit=nk(0x156B8); pte=pte_lit & 0x7fffffff
assert (nk(0x156B0,'H'),pte_lit,pte,nk(0x156BC),nk(0x15530)) == (0x5800,0x8d4f194a,0x0d4f194a,0xff000000,0x8d4f1800)
physical=pte & 0x1ffffc00
assert physical==0x0d4f1800 and (pte&0x90)==0 and ((pte>>5)&3)==2
assert nk(0x115DC+15*4)-0x8c1e0000==0x1e250
cases=[
 ('nk.exe',0x1560e,0x15612,{},'unmapped operand ff000000/4 at 00015612',3),
 ('coredll.dll',0x1fa2fb8,0x1fa2fcc,{'r4':0x1fa0000,'r5':1,'r6':0},'external control transfer fffff9f9',13),
 ('coredll.dll',0x1fa99f8,0x1fa9a04,{},'unmapped operand 00005808/4 at 01fa9a04',7),
]
receipt={'scope':'cold_stock_instructions_no_mmu_write_no_ce_dispatch','static_pte':{'vpn':0x5800,'ppn_base':physical,'kb':1,'user_writable':False,'nk_alias':nk(0x15530)},'cases':[probe(*case) for case in cases]}
print(json.dumps(receipt,sort_keys=True))
