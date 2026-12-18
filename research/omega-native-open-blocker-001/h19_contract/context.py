"""Bind H18 v1 checkpoints to an explicit no-hook laboratory configuration."""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys

def run(vm_dir,support):
    sha=lambda b:hashlib.sha256(b).hexdigest()
    vmhash=sha((vm_dir/'s4_field_291.py').read_bytes())
    helperhash=sha((support/'tools/ncdr228_checkpoint.py').read_bytes())
    if (vmhash,helperhash)!=('9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8',
                             '0cd04408f7c6eef13bb7c01e7ed3914186981ad7154238f1f547c507a60cd1fd'):
        raise ValueError('dependency revision')
    sys.path[:0]=[str(vm_dir.resolve()),str(support.resolve())]
    import s4_field_291 as engine
    from tools import ncdr228_checkpoint as helper
    if sha(Path(engine.__file__).read_bytes())!=vmhash or sha(Path(helper.__file__).read_bytes())!=helperhash:
        raise ValueError('import shadowing')
    p,m=0x30000000,0x31000000
    def execute(program,external,split,resume=None,extent=14,param=0,budget=30):
        abi={'r4':engine.OUT,'r5':m,'r6':param}
        opts=dict(allowed=(p,p+extent),output_size=4,stop_at=engine.SENTINEL)
        manifest=dict(schema='h19-no-hooks-v1',vm_sha256=vmhash,helper_sha256=helperhash,
          backend=importlib.metadata.version('pypcode'),isa='SuperH4:LE:32:default',
          runner_sha256=sha(Path(__file__).read_bytes()),
          rom=[p,len(program),sha(program)],maps=[[m,len(external),sha(external)]],
          input_sha256=sha(b''),entry=p,split=split,abi=abi,allowed=[p,p+extent],
          stop=engine.SENTINEL,output_size=4,total_budget=budget,
          policy=dict(readonly_rom_and_maps=True,call_hooks=False,copy_shortcuts=False,mmio=False))
        class Mapped(engine.VM):
            def read(self,a,n):
                if a<m+len(external) and a+n>m:
                    if not m<=a<=m+len(external)-n:raise ValueError('partial map access')
                    return external[a-m:a-m+n]
                return super().read(a,n)
            def put(self,a,data):
                if a<p+len(program) and a+len(data)>p or a<m+len(external) and a+len(data)>m:
                    raise ValueError('read-only range')
                return super().put(a,data)
        v=Mapped(program);v.base=p
        if resume is None:
            cap=[]
            out,_=v.run(b'',entry=p,abi=abi,budget=budget,checkpoint_at=(p+split,),
                        checkpoint_observer=cap.append,**opts)
            [checkpoint]=cap
            resume={'manifest':manifest,'state':checkpoint}
        else:
            if resume['manifest']!=manifest:raise ValueError('lab manifest mismatch')
            cp=resume['state']
            remaining=budget-cp['payload']['steps']
            if remaining<1:raise ValueError('checkpoint budget exhausted')
            out,_=v.run(b'',resume=cp,budget=remaining,**opts)
        return (out,v.mem,v.reg,v.unique,v.steps),resume
    cases=[('read',bytes.fromhex('526112240b000900')+bytes(8),0,19),
      ('read_then_delay',bytes.fromhex('526101a0057163e112240b000900')+bytes(8),8,24)]
    rows=[]
    for name,prog,split,expected in cases:
        original,pack=execute(prog,b'\x13\0\0\0',split)
        resumed,_=execute(prog,b'\x13\0\0\0',split,json.loads(json.dumps(pack)))
        if original!=resumed or int.from_bytes(original[0],'little')!=expected:
            raise ValueError('resume mismatch')
        errors=[]
        for label,mapped,kw in [('mapping',b'ABCD',{}),('range',b'\x13\0\0\0',{'extent':12}),
          ('abi',b'\x13\0\0\0',{'param':1}),('budget',b'\x13\0\0\0',{'budget':31})]:
            try:execute(prog,mapped,split,pack,**kw)
            except ValueError as ex:
                if str(ex)!='lab manifest mismatch':raise
                errors.append(label)
            else:raise ValueError('mismatch accepted')
        rows.append(dict(case=name,steps=resumed[-1],output=expected,split=split,rejected=errors,manifest=pack['manifest']))
    return dict(scope='local_authored_fixtures_no_CE',cases=rows)

if __name__=='__main__':print(json.dumps(run(*(Path(p) for p in sys.argv[1:])),sort_keys=True))
