"""Detached SH4 style control; no COM object supplied, no calls to the device."""
from pathlib import Path
import hashlib,sys,struct,json,uuid
from tools.s4_field_291 import VM
assert __debug__
root=Path(sys.argv[1])
def read(i,pin):
    d=(root/f'section_{i}.bin').read_bytes()
    assert hashlib.sha256(d).hexdigest()==pin
    return d
code=read(0,'128d2c12121044a6f6c96d015175dc1c8585676ae415bc998db5ff407d18bcaa')
data=read(1,'c6b87f44d2d666eb5d169e8ca5ca096fe6f2d485dd665210915105ee0caafbf5')
reg=read(5,'59237e88fb3c1edb741d4d787d45ac7c325ea5c1257eae6dc1cb1dd905a3cf8e')
cls='90B1E679-E2BF-11D3-B8A8-0050DA37323E'
assert data[0x8c:0x9c]==uuid.UUID(cls).bytes_le and data[0x7c:0x8c]==uuid.UUID('a1e0778f-e08d-11d3-b342-0060087af7ef').bytes_le
assert ('GFX.GFXEngine\\CLSID\\Default="{'+cls+'}"').encode() in reg
def u(a):
    return struct.unpack_from('<I',code,a-0x1371000)[0] if a<0x138c000 else struct.unpack_from('<I',data,a-0x138c000)[0]
assert u(0x1393de4+16)==0x137e170 and u(0x137e460)==0x1386dec
assert u(0x1386fdc)==0x1398e08 and u(0x1398e08+60)==0x1385918
for literal,label in [(0x137e1f0,'CGFXEngine::CreateSurface'),(0x1385a78,'CGFXSurface::SetLineStyle')]:
    assert data[u(literal)-0x138c000:].startswith(label.encode('utf-16le'))
vm=VM(code)
vm.base=0x1371000
def ins(a,expected):
    op=vm.ctx.disassemble(code[a-vm.base:a-vm.base+2],a).instructions[0]
    assert op.mnem+' '+op.body==expected
ins(0x137e182,'mov r6,r8')
ins(0x137e31e,'mov.l 0x137e460,r0')
ins(0x137e320,'jsr @r0')
ins(0x137e33e,'mov.l r11,@r8')
ins(0x1386e7e,'mov.l 0x1386fdc,r1')
ins(0x1386eb2,'mov.b r1,@r8')
ins(0x138593e,'mov.l @(0x3c,r2),r2')
nav=root.parent/'NavigationRem.dll'
nt=(nav/'section_0.bin').read_bytes()
nr=(nav/'section_1.bin').read_bytes()
assert hashlib.sha256(nt).hexdigest()=='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'
assert hashlib.sha256(nr).hexdigest()=='87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751'
assert struct.unpack_from('<I',nt,0x104a670-0xfd1000)[0]==0x10c4ecc
assert b'GFXSetLineStyle: Failed to set line style of IGFXSurface' in nr[0xc4ecc-0xb4000:0xc4ecc-0xb4000+96]
checks=[]
for n in (0,1,233,234,235,236,32767,-1):
    addr=0x17200000
    stop=0x1385994 if n<=234 else 0x1385954
    vm.run(b'',entry=0x1385948,abi=dict(r9=addr),setup=lambda m:m.put(addr+12,struct.pack('<h',n)),allowed=(0x1385948,0x1385952),stop_at=stop,budget=12)
    assert vm.regs()['r7']==n&0xffffffff
    checks.append([n,hex(stop)])
print(json.dumps(dict(scope="DETACHED_STYLE_BRANCH_ONLY",status="NO_GO",engine_slot_10="CreateSurface",surface_slot_3c="SetLineStyle",signed_field_offset=12,above_branch_limit=234,controls=checks,live_receiver=False,cid=False),indent=2))
