"""Read stock NK method pointers and disassemble timer proof anchors."""
import hashlib,json,struct,sys
from pathlib import Path
import pypcode

def run(nk_path,core_path):
    nk,core=nk_path.read_bytes(),core_path.read_bytes()
    if hashlib.sha256(nk).hexdigest()!='ff5d38464459792fda08ea3a7dc128316758823a90412abe13a7dcb0ddfefcf1' or hashlib.sha256(core).hexdigest()!='9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f':
        raise ValueError('stock text revision')
    def w(a): return struct.unpack_from('<I',nk,a-0x11000)[0]
    assert w(0x11824)==0x8c1f15dc
    assert w(0x115dc+13*4)==0x8c21329c and w(0x115dc+2*4)==0x8c1f92d4
    assert struct.unpack_from('<H',core,0x1fa8daa-0x1fa1000)[0]==0xfde7
    assert struct.unpack_from("<H",core,0x1fa8e92-0x1fa1000)[0]==0xfdfd
    sh=pypcode.Context('SuperH4:LE:32:default')
    def asm(a):
        q=sh.disassemble(nk[a-0x11000:a-0x11000+2],a).instructions[0]
        return q.mnem+' '+q.body
    addresses=(0x331fe,0x33206,0x3320c,0x33226,0x33232,0x34e14,
               0x34e24,0x34e26,0x34e28,0x34e2a,0x34e2c,0x34e2e,0x3329c)
    return dict(scope='static_unchanged_kernel_no_exception_dispatch_or_interrupt_executed',
                tick_slot=13,api_set_create_slot=2,tick_token='0xfffffde7',
                tick_entry='0x3329c',timer_irq_handler='0x34e10',
                anchors={hex(a):asm(a) for a in addresses})

if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True))
