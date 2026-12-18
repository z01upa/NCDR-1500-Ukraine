"""Execute the OEM compatibility-family leaf on eight actual ISO headers and pinned H6.
No mutable media image, live provider, file-open result, or registration.
"""
import argparse, hashlib, json, re, struct, sys, tempfile, zipfile
from pathlib import Path
import regional_metadata as media

VM_SHA='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
H6='b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c'
H6_MP0='87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0'

def sha(x):return hashlib.sha256(x).hexdigest()

def run(rom,vm,folder,h6,stages):
    sys.path.insert(0,str(stages/'h19_contract'))
    from version import PINS
    media.need(sha(vm.read_bytes())==VM_SHA,'wrong VM')
    sys.path.insert(0,str(vm.parent))
    from s4_field_291 import VM
    bs={}
    for mod,i,base,n,pin in PINS:
        b=(rom/mod/f'section_{i}.bin').read_bytes()
        media.need(sha(b)==pin,'wrong stock section')
        bs[base]=b.ljust(n,b'\0')
    class Stock(VM):
        def read(self,a,n):
            for base,b in bs.items():
                if base<=a<=base+len(b)-n:return b[a-base:a-base+n]
            return super().read(a,n)
    def new():
        v=Stock(bs[0xfd1000]);v.base=0xfd1000;return v
    t,out,ref=0x17100000,0x17100040,0x17100100
    shared=dict(allowed=(0x1017934,0x1017a0e),allowed_extra=((0x1fa1000,0x1fe0000),(0xff88a4,0xff88a8)),budget=2000)
    v=new();v.run(b'',entry=0x10179f0,abi={'r4':ref},setup=lambda m:m.put(ref,bytes(16)),**shared)
    family=v.read(ref,5)
    media.need(family==b'4.4.\0','family initializer differs')
    def test(raw):
        media.need(len(raw)==16 and 0 in raw,'bad field extent')
        def setup(m):
            m.put(t,raw);m.put(ref,family);m.put(out,b'\x55'*4)
        v=new();v.run(b'',entry=0x101796c,abi={'r4':t,'r5':ref,'r6':out},setup=setup,**shared)
        status=struct.unpack('<i',struct.pack('<I',v.regs()['r0']))[0]
        result=struct.unpack('<I',v.read(out,4))[0]
        return dict(status=status,comparison=None if result==0x55555555 else bool(result),
                    field_sha256=sha(raw),native_steps=v.steps)
    out_rows={}
    for k in media.ISOS:
        candidates=sorted(folder.glob(f'*CD_{k}*'))
        direct=[p for p in candidates if p.name.endswith('.iso')]
        if direct:
            media.need(len(direct)==1,'ambiguous ISO')
            d=media.load(direct[0],k)[2]
        else:
            parts=[p for p in candidates if re.search(r'\.7z\.\d{3}$',p.name)]
            media.need(len(parts)>1 and [int(p.suffix[1:]) for p in parts]==list(range(1,len(parts)+1)),'missing transport')
            with tempfile.TemporaryDirectory(prefix='format-corpus-') as p:
                iso=Path(p)/'read-only-original.iso'
                media.multisplit(parts,iso)
                d=media.load(iso,k)[2]
        out_rows[k]={n:test(d[n][1][64:80]) for n in ('MP0','ABC')}
    media.need(sha(h6.read_bytes())==H6,'wrong H6')
    with zipfile.ZipFile(h6) as z:
        b=z.read('KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab')
    media.need(sha(b)==H6_MP0 and b[64:80]==bytes(16),'wrong H6 author header')
    a=test(b[64:80])
    media.need(all(q['status']==0 and q['comparison'] for e in out_rows.values() for q in e.values())
               and not a['comparison'],'unexpected family contrast')
    return dict(scope='isolated OEM predicate 101796c, actual on-disk fields; not file open or registration',
                expected_family='4.4.',original_iso_fields=out_rows,h6_author_field=a,h6_author_mp0_sha256=H6_MP0,
                h26_physical_bytes_tested=False,release='NO_GO')
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for k in ('rom','vm','originals','h6','stages'):cli.add_argument(k,type=Path)
    a=cli.parse_args()
    print(json.dumps(run(a.rom,a.vm,a.originals,a.h6,a.stages),sort_keys=True,indent=2))
