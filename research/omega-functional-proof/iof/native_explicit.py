"""Replay native explicit IOF/IL consumer with bounded semantic records.

The file callback models a proven 3072-byte cache window. This is not an
implicit-index decoder or a claim of native media registration.
"""
import hashlib
import json
from pathlib import Path
import struct
import sys

from tools.s4_field_291 import VM, OUT, NODE

HEADER = 94
WINDOW = 57
PAGE = 3072
ROM_BASE = 0xFD1000
ROM_SHA = '91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'


def cache_window(data, offset, fill):
    if not 0 <= offset < len(data):
        raise ValueError("record starts outside the logical IL")
    if (offset + HEADER) % PAGE + WINDOW > PAGE:
        # This scoped shim must never model inter-page or absent-page reads.
        raise ValueError("request crosses the modeled page")
    logical = data[offset:offset+WINDOW]
    return logical + bytes([fill]) * (WINDOW-len(logical)), len(logical)


def decode(doc, rom, fill):
    if hashlib.sha256(rom).hexdigest() != ROM_SHA:
        raise ValueError("owner-local NavigationRem text does not match")
    if not __debug__:
        raise RuntimeError("run without -O")
    class Low(VM):
        def read(self, addr, n):
            if ROM_BASE <= addr and addr + n <= ROM_BASE + len(rom):
                return rom[addr-ROM_BASE:addr-ROM_BASE+n]
            return super().read(addr, n)
    vm = Low(rom)
    il = bytes.fromhex(doc['il_after94'])
    iof = {int(k):bytes.fromhex(v) for k,v in doc['explicit_iof'].items()}
    ptr = owner = None
    def ret(m, value):
        m.set(m.ctx.registers['r0'], value)
    def read_args(m, resource, size, offset):
        r = m.regs()
        pos = struct.unpack('<I',m.read(r['r15']+16,4))[0]
        if (r['r4'],r['r5'],r['r7'],pos) != (0,resource,size,offset):
            raise ValueError("unexpected native resource read")
        return r['r6']
    def read_il(m):
        dest = read_args(m,23,WINDOW,ptr)
        data,_ = cache_window(il,ptr-HEADER,fill)
        m.put(dest,data)
        ret(m,0)
    def read_iof(m):
        m.put(read_args(m,24,6,HEADER+6*owner),iof[owner])
        ret(m,0)
    def memcpy(m):
        r = m.regs()
        m.put(r['r4'],m.read(r['r5'],r['r6']))
        ret(m,r['r4'])
    def strlen(m):
        # Reject strings which could only find termination in allocator tail.
        start = m.regs()['r4']
        for n in range(46):
            if m.read(start+n,1) == b'\0':
                ret(m,n)
                return
        raise ValueError("no terminator within native label window")
    hooks = {(0x1001eee,0x101e4bc):read_il,(0x1001572,0x101e4bc):read_iof}
    hooks.update({(p,0xff8868):strlen for p in (0x10024b8,0x1002412)})
    hooks.update({(p,0x101f670):memcpy for p in (0x10024a4,0x10024b2)})
    hooks.update({(p,0x101213c if p in (0x1001ede,0x100155c) else 0x101217c):lambda m:ret(m,0)
                  for p in (0x1001ede,0x1001ef8,0x1001f1a,0x100155c,0x1001586)})
    rows = []
    for owner,iof_row in sorted(iof.items()):
        ptr,count = struct.unpack('<IH',iof_row)
        if not 2 <= count < 0x8000:
            raise ValueError("not an explicit list")
        dst,_ = vm.run(b'',entry=0x1001548,abi=dict(r4=owner,r5=OUT),
                        allowed=(0x1001548,0x10015c8),call_hooks=hooks)
        assert (vm.regs()['r0'],struct.unpack_from('<H',dst)[0]) == (ptr,count)
        for _ in range(count):
            window,n = cache_window(il,ptr-HEADER,fill)
            # Bound by the logical bytes and independently verify native stride.
            nul = window.find(b'\0',11,n)
            if nul < 12:
                raise ValueError("missing nonempty in-bounds label")
            label = window[11:nul].decode('cp1252')
            target,key = struct.unpack_from('<II',window)
            if doc['names'].get(str(target)) != label:
                raise ValueError("target/label mismatch")
            dst,_ = vm.run(b'',entry=0x1001ed0,abi=dict(r4=owner,r5=ptr,r6=OUT),
                            allowed=(0x1001ed0,0x10024dc),call_hooks=hooks,budget=800)
            assert vm.regs()['r0'] == 0
            assert dst[:4] == window[:4] and dst[56:60] == window[4:8]
            assert dst[4:4+nul+1-8] == window[8:nul+1]
            vm.run(b'',entry=0x1002404,abi=dict(r4=NODE),setup=lambda m:m.put(NODE,dst),
                   allowed=(0x1002404,0x100241e),call_hooks=hooks)
            assert vm.regs()['r0'] == nul+1
            rows.append(dict(owner=owner,target=target,packed_key=key,label=label,
                             offset=ptr,stride=nul+1,logical_window=n,allocation_tail=WINDOW-n))
            ptr += nul+1
    return rows


if __name__ == '__main__':
    doc = json.loads(Path(sys.argv[1]).read_bytes())
    rom = Path(sys.argv[2]).read_bytes()
    first,second = (decode(doc,rom,f) for f in (0,165))
    if first != second:
        raise RuntimeError("semantic output depends on the modeled allocation tail")
    print(json.dumps(dict(mp0=doc['mp0'],fill_controls=[0,165],records=first,
                          scope="native detached consumers; modeled cache window, no registered destination"),
                     indent=2,sort_keys=True))
