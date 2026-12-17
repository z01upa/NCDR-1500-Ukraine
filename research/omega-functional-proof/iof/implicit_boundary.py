"""Measure only stock IOF lookup boundary for Delft's implicit owner."""
from pathlib import Path
import hashlib,json,struct,sys
from tools.s4_field_291 import VM,OUT
from native_explicit import ROM_BASE,ROM_SHA
from il_heads import logical

def run(iof,rom):
    stock=iof.read_bytes(); text=rom.read_bytes()
    if hashlib.sha256(stock).hexdigest()!='2b1bfde85afd2140071e0802c47538e3aa1551a161cca444d8e9d79fa8efcd1b' or hashlib.sha256(text).hexdigest()!=ROM_SHA:
        raise ValueError('input mismatch')
    decoded=logical(iof);owner=357935;position=94+6*owner;reads=[]
    class Low(VM):
        def read(self,a,n):
            if ROM_BASE<=a and a+n<=ROM_BASE+len(text):return text[a-ROM_BASE:a-ROM_BASE+n]
            return super().read(a,n)
    vm=Low(text)
    def ret(m):m.set(m.ctx.registers['r0'],0)
    def read(m):
        r=m.regs();p=struct.unpack('<I',m.read(r['r15']+16,4))[0]
        if (r['r4'],r['r5'],r['r7'],p)!=(0,24,6,position):raise ValueError('unexpected read')
        reads.append(p);m.put(r['r6'],decoded[p:p+6]);ret(m)
    out,_=vm.run(b'',entry=0x1001548,abi=dict(r4=owner,r5=OUT),
          allowed=(0x1001548,0x10015c8),call_hooks={(0x1001572,0x101e4bc):read,
          (0x100155c,0x101213c):ret,(0x1001586,0x101217c):ret})
    if reads!=[position]:raise ValueError('wrong IOF lookup')
    return dict(rom_sha256=ROM_SHA,iof_sha256=hashlib.sha256(stock).hexdigest(),
                scope='DIRECT_IOF_ACCESSOR_ONLY_NO_IMPLICIT_EXPANSION',owner=owner,
                accessor_return=vm.regs()['r0'],accessor_out16=struct.unpack_from('<H',out)[0],
                raw_pointer_and_word=struct.unpack_from('<IH',decoded,position),reads=reads,
                implicit_expansion_entered=False,registered=False)
if __name__=='__main__':print(json.dumps(run(*map(Path,sys.argv[1:])),indent=2))
