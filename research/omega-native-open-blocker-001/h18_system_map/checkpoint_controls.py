"""Test the existing checkpoint helper, strictly on locally authored SH4 code."""
import copy
import hashlib
import json
from pathlib import Path
import sys

def run(vm_dir, repo):
    def pin(p, expected):
        if hashlib.sha256(p.read_bytes()).hexdigest()!=expected:
            raise ValueError('interpreter/checkpoint revision')
    pin(vm_dir/'s4_field_291.py','9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8')
    pin(repo/'tools/ncdr228_checkpoint.py','0cd04408f7c6eef13bb7c01e7ed3914186981ad7154238f1f547c507a60cd1fd')
    sys.path[:0]=[str(vm_dir.resolve()),str(repo.resolve())]
    from s4_field_291 import VM,OUT
    from tools import ncdr228_checkpoint
    assert Path(ncdr228_checkpoint.__file__).resolve()==(repo/'tools/ncdr228_checkpoint.py').resolve()
    base=0x30000000
    def new(r):
        v=VM(r);v.base=base;return v
    configurations=[
        ('straight','07e00224057042610c3112240b000900',(4,8,12),(4,8,12),19),
        ('delayed_branch','07e001a0057063e002240b000900',(4,6,8),(8,),12),
    ]
    controls=[]
    for label,hexcode,requested,seen,target in configurations:
        rom=bytes.fromhex(hexcode)+bytes(8)
        args=dict(allowed=(base,base+14),output_size=4)
        entry=dict(entry=base,abi={'r4':OUT})
        reference=new(rom)
        expected,_=reference.run(b'',**args,**entry)
        caps=[]
        new(rom).run(b'',**args,**entry,checkpoint_at=tuple(base+a for a in requested),checkpoint_observer=caps.append)
        if tuple(x['payload']['pc']-base for x in caps)!=seen:
            raise ValueError('checkpoint split occurred inside branch delay')
        for cp in caps:
            last=new(rom)
            got,_=last.run(b'',**args,resume=json.loads(json.dumps(cp)))
            if got!=expected or int.from_bytes(got,'little')!=target or (
                last.mem,last.reg,last.unique,last.steps)!=(reference.mem,reference.reg,reference.unique,reference.steps):
                raise ValueError('resume diverged from continuous run')
        controls.append(dict(case=label,requested=requested,boundaries=seen,output=target,steps=reference.steps))
    cp=caps[0]
    tampered=copy.deepcopy(cp);tampered['payload']['pc']+=2
    rejected=[]
    for name,row,image,state,kw in [
        ('tampered',b'',rom,tampered,{}),('different_input',b'X',rom,cp,{}),
        ('different_rom',b'',rom[:-1]+b'X',cp,{}),('different_stop',b'',rom,cp,{'stop_at':base+14}),
        ('override_abi',b'',rom,cp,{'abi':{'r0':1}})]:
        try: new(image).run(row,**args,resume=state,**kw)
        except ValueError: rejected.append(name)
        else: raise ValueError(f'accepted mismatch {name}')
    return dict(scope='authored_CPU_only_no_CE_state', controls=controls, rejected=rejected)

if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True))
