"""Host-backed original FEA resource dispatch only. No native inflate/device claim."""
import hashlib,json,struct,sys,zlib
from pathlib import Path
from tools.s4_field_291 import VM,STACK
sha=lambda x:hashlib.sha256(x).hexdigest()
p=lambda x:struct.pack('<I',x)
code,fea=(Path(k).read_bytes() for k in sys.argv[1:])
assert sha(code)=='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'
assert sha(fea)=='c5b602bc7b11b5788b7e7222593f7ec27391e695f563245398ddda5ac5c8e0eb'
directory=struct.unpack_from('>I',fea,172)[0]
i=180534
a,n,c,b=struct.unpack_from('>IIHI',fea,directory+10*i)
payload=fea[a:b]; packed=len(payload)
assert (n,c,packed)==(49360,52,16328)
z=zlib.decompressobj();plain=z.decompress(payload,n+1)
assert z.eof and not z.unused_data and not z.unconsumed_tail and len(plain)==n
dest,scratch,frame=0x17000000,0x17020000,STACK+0x20
calls=[]
def cb(m):
    rr=m.regs()
    assert (rr['r4'],rr['r5'],rr['r6'],rr['r7'])==(0,15,scratch,packed)
    assert int.from_bytes(m.read(STACK+16,4),'little')==a
    m.put(scratch,payload)
    m.set(m.ctx.registers['r0'],0)
    calls.append((15,a,packed))
def setup(m):
    m.put(0x30dedf0,p(scratch))
    m.put(frame,p(0)+p(15)+p(dest)+p(0)+p(n)+p(a))
    m.put(dest,bytes([0xa5])*n)
    m.put(scratch,bytes([0x5a])*(packed+1))
    m.put(scratch-1,b'\x5a')
v=VM(code)
v.run(b'',entry=0x301e36c,stop_at=0x01053ed0,allowed=(0x301e36c,0x301e43e),abi={'r14':frame,'r13':packed,'r9':0x30dedf0,'r10':0,'r6':scratch},setup=setup,call_hooks={(0x301e394,0x301e4bc):cb},budget=60)
assert len(calls)==1
assert tuple(v.regs()[f'r{x}'] for x in range(4,8))==(dest,n,scratch,packed)
assert v.read(scratch,packed)==payload
assert v.read(scratch-1,1)==v.read(scratch+packed,1)==b'\x5a'
assert v.read(dest,n)==bytes([0xa5])*n
print(json.dumps(dict(scope='ORIGINAL_HOST_ADAPTED_RESOURCE15_DISPATCH_ONLY',cell=i,logical_bytes=n,packed_bytes=packed,steps=v.steps,packed_sha256=sha(payload),logical_sha256_by_independent_zlib=sha(plain),decoder_entry='0x01053ed0',last_executed_pc=hex(v.pc),code_sha256=sha(code),fea_sha256=sha(fea),call=calls[0]),indent=2))
