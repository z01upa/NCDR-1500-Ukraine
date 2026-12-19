"""Observe stock display-driver ABI-table handoff; no live handles or graphics fake."""
from argparse import ArgumentParser
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
from struct import pack, unpack

PINS=(
    ('gwes.exe',0,0x00011000,377544,'d2f76ed8ade53e3161b684e2ae456f41a60b51496b123ca40db6157fc95a1536'),
    ('gwes.exe',1,0x0006e000,17280,'f2e894de8ad407c7150935fbdfb81dc117c7f3458d01cff9c767b8d15de58d96'),
    ('ddi.dll',0,0x00961000,62287,'4f7a30013b292ed999c4b3fbf04d4b23a225136d57a2446fc84e0e1f1a63cbec'),
    ('ddi.dll',1,0x00971000,27232,'e61dca3e6e3acbd86e96540b531704366fcca13a0ee8fdd82a2325d565540100'),
    ('ddi.dll',2,0x00978000,1920,'bc68d9062296c2e04cf47182c622ceb9e71b058627857701277e6f2f9f7c5dc1'),
    ('coredll.dll',0,0x01fa1000,259545,'9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'),
    ('coredll.dll',1,0x01fe1000,420,'9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd'),
    ('coredll.dll',2,0x01fe2000,8280,'eca6e42cb69ab3705874b6d84bcef949c0fb739e54f8e0529492d49332e4c465'),
    ('coredll.dll',3,0x01fe5000,93700,'c9dcc1a0f3f889d9c46a970b27bf280ba39edfc0f358911429d77c78d6d15a72'),
)
STACK_VM='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'

def need(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return sha256(data).hexdigest()

def run(modules, vmfile):
    import pypcode
    need(pypcode.__version__=='3.3.3','wrong PyPcode replay version')
    need(sha(vmfile.read_bytes())==STACK_VM,'wrong stock VM')
    spec=importlib.util.spec_from_file_location('baseline_stock_vm',vmfile)
    vm=importlib.util.module_from_spec(spec);spec.loader.exec_module(vm)
    blocks={}
    for mod,i,va,virtual,pin in PINS:
        raw=(modules/mod/f'section_{i}.bin').read_bytes()
        need(sha(raw)==pin and len(raw)<=virtual,'wrong graphics module')
        blocks[va]=raw.ljust(virtual,b'\0')
    class CPU(vm.VM):
        def read(self,a,n):
            for lo,buf in blocks.items():
                if lo<=a<=lo+len(buf)-n:
                    b=bytes(self.mem.get(x,buf[x-lo]) for x in range(a,a+n))
                    if 0x971000<=a<0x977a60:
                        self.reads.append(dict(addr=a,size=n,value=int.from_bytes(b,'little')))
                    return b
            return super().read(a,n)
    def fresh(addr):
        v=CPU(blocks[addr]);v.base=addr;return v
    def word(buf):
        return int.from_bytes(buf,'little')

    # Enter stock GWES parameter-pack block after its loader branch, without
    # setting an HMODULE or target pointer. Arrest before dispatch.
    # r14 points to the caller scratch portion of our own test ABI frame.
    PARENT=0x17100000
    OUT=vm.OUT
    s=fresh(0x11000)
    s.run(b'',entry=0x41b9a,abi={'r14':PARENT},allowed=(0x41b9a,0x41bf2),
          setup=lambda v:v.put(PARENT+0x20,pack('<I',OUT)),stop_at=0x41bf4,output_size=108)
    r=s.regs()
    need((r['r4'],r['r5'],r['r6'],r['r7'],s.val(s.ctx.registers['r13']))==(0x20001,0x6c,OUT+0x38,vm.STACK+0x40,0),
         'wrong GWES driver-enable ABI or target was initialized')
    callbacks=s.read(r['r7'],52)
    words=unpack('<13I',callbacks)
    need(len(set(words))==13 and all(0x11000<=x<0x6d2c8 for x in words),
         'invalid stock callback table')
    watch=((OUT-4,OUT+112,'caller output'),(0x9759f4,0x975a28,'stored GWES callbacks'))
    stock_table=blocks[0x961000][0x4f8:0x4f8+108]
    samples={}
    for name,binary_version,table_bytes in (('as_written_by_gwes',r['r4'],r['r5']),
                ('incompatible_version',r['r4']-1,r['r5']),('short_dispatch_size',r['r4'],r['r5']-4)):
        cpu=fresh(0x961000)
        events=[]
        guard=b'\x7d'*116
        result,_=cpu.run(callbacks,entry=0x962160,abi=dict(r4=binary_version,r5=table_bytes,r6=OUT,r7=vm.NODE),
            setup=lambda v:v.put(OUT-4,guard),allowed=(0x962160,0x962170),
            allowed_extra=((0x969d18,0x969da4),),watch=watch,observer=events.append,budget=250,output_size=108)
        got=cpu.regs()['r0']
        good=name=='as_written_by_gwes'
        need(got==int(good) and result==(stock_table if good else guard[4:-4]),'wrong DDI stock version/size decision')
        need(cpu.read(OUT-4,4)==cpu.read(OUT+108,4)==b'\x7d'*4,'mutated output guard')
        v_written=tuple(word(cpu.read(0x975a24-4*i,4)) for i in range(13))
        need(v_written==words,'callback globals not written by stock code')
        wr=[e for e in events if e['kind']=='WRITE']
        need(sum(e['provenance']==['stored GWES callbacks'] for e in wr)==13 and
             sum(e['provenance']==['caller output'] for e in wr)==(27 if good else 0),'unexpected write counts')
        samples[name]=dict(native_return=got,steps=cpu.steps,caller_output_sha256=sha(result),
                callback_global_writes=13,dispatch_words_written=27 if good else 0)
        if good:
            dispatch=result

    # From the emitted data, verify the exact entry later used by GWES.
    # Call it directly with the same documented numerical/null output
    # arguments from 41bfc..41c0a. This separate cold VM deliberately does not
    # transplant a process state or any loaded display object.
    target=word(dispatch[0x44:0x48])
    need(target==0x96a504,'stock first callback differs')
    a=fresh(0x961000)
    cold_trace=[]
    try:
        a.run(b'',entry=target,abi=dict(r4=123,r5=0,r6=0),
             allowed=(0x961000,0x970340),allowed_extra=((0x1fa1000,0x1fe0500),),
             watch=((0x971504,0x971508,'GPE singleton'),(0x971004,0x971008,'allocator binding')),
             observer=cold_trace.append,budget=500,output_size=0)
    except ValueError as exc:
        halt=str(exc)
    else:
        raise ValueError('unexpected cold driver callback completion')
    need((halt,a.pc,a.steps)==('unmapped operand 00005808/4 at 01fa9a04',0x1fa9a04,67),
         'unexpected cold GPE initialization cut')
    need(any(e['addr']==0x971004 and e['value']==0x1fa307c for e in cold_trace),
         'stock allocator binding not observed') 
    need(a.read(0x971504,4)==bytes(4),'unexpected cold display object')
    need(any(e['addr']==0x971504 and e['value']==0 for e in cold_trace),'cold singleton not read')
    return dict(schema='mf004-stock-display-abi-bound-v1',release='NO_GO',
      scope='native GWES argument block, detached original DDI ABI handshake and separate cold stock DDI callback',
      gwes_pack=dict(entry='0x41b9a',before_drvenable_dispatch='0x41bf4',steps=s.steps,
                     version=r['r4'],dispatch_bytes=r['r5'],callback_words=13,callbacks_sha256=sha(callbacks),
                     actual_module_loader_called=False),
      ddi_enable=dict(entry='0x962160',observed=samples),
      next_stock_callback=dict(entry=hex(target),gwes_callsite='0x41c08',
          expected_dispatch_offset='0x44',driver_kind_argument=123,output_arguments_null=True,
          state='cold_unlaunched_module',steps=a.steps,halt=halt,pc=hex(a.pc),
          source_memory=[dict(pc=e['pc'],address=hex(e['addr']),value=hex(e['value']))
                         for e in cold_trace if e['kind']=='READ'],
          gpe_created=False,actual_native_allocation_returned=False),
      directdraw_surface_created=False,gwes_booted=False,
      systems_substituted=False,changes_to_rom=False,native_backend_draw=False,first_frame=False)

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('modules',type=Path);p.add_argument('vmfile',type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
