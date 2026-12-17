"""FILE_EXACT detached 00FFE410 from the NaviDB RoadList output, not a UI destination."""
from pathlib import Path
import sys,json,struct,hashlib
EXPECTED_CONTROL='64c62b72235ae1172be186ec4162da96bd0e822ab7151f1cd392602219ca330d'
ALLOWED_RD={'1f43abce3f4f1cce30a7e2a01b4e1d4c1faa7a0e65599ccdb311e2aec257eca9','f39594bdcfb71378882372915374cc958f86d48c961fd965f87fb9a65a88b3cb'}
from tools.s4_field_291 import STACK,VM
if not __debug__:raise RuntimeError('requires assertions')
nav,meta,rd,cty_path,evidence=map(Path,sys.argv[1:])
rom=nav.read_bytes(); raw=rd.read_bytes()
sha=lambda r:hashlib.sha256(r).hexdigest()
assert sha(rom)=='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'
sources=json.loads(evidence.read_bytes())
from src.readers.ncdx_container import decode_bytes
cty_file=cty_path.read_bytes()
_,cty=decode_bytes(cty_file)
assert len(cty)==94+178*int.from_bytes(cty[86:90],'little')
kind,count,sz=struct.unpack_from('<HII',raw,84)
assert len(raw)==sz==94+60*count and count==2548 and kind==4
sec=json.loads(meta.read_bytes())
def load(i):
 b=nav.with_name(f'section_{i}.bin').read_bytes()
 assert sha(b)==sec['sections'][i]['sha256']
 return b
ro=load(1);data=load(2)
assert ro[0xbd88:0xbd8b]==b'rd\0'
assert int.from_bytes(rom[0x301606c-0x2fd1000:0x3016070-0x2fd1000],'little')==0x010bfd88
bss=0x10d7000+len(data);end=bss+sec['sections'][2]['virtual_zero_tail']
def p(x):return struct.pack('<I',x)
out=0x21000000
class Probe(VM):
 def read(self,a,n):
  if a==self.pc and n==2:self.visited.append(a)
  if 0xfd1000<=a and a+n<=0xfd1000+len(rom):return rom[a-0xfd1000:a-0xfd1000+n]
  if 0x10b4000<=a and a+n<=0x10b4000+len(ro):return ro[a-0x10b4000:a-0x10b4000+n]
  if 0x10d7000<=a and a+n<=end:return bytes(self.mem.get(a+j,data[a+j-0x10d7000] if a+j<bss else 0) for j in range(n))
  return super().read(a,n)
def ret(m,x):m.set(m.ctx.registers['r0'],x)
def z(m,a):
 r=bytearray()
 while True:
  b=m.read(a+len(r),1)
  if b==b'\0':return bytes(r)
  r.extend(b);assert len(r)<100
def reader(m):
 r=m.regs(); offset=int.from_bytes(m.read(r['r15']+16,4),'little')
 resource=r['r5'];blob={0:raw,3:cty}[resource]
 assert r['r4']==0 and 0<=offset<offset+r['r7']<=len(blob)
 b=blob[offset:offset+r['r7']]
 reads.append(dict(resource=resource,pc=hex(m.pc),offset=offset,size=len(b),sha256=sha(b)))
 m.put(r['r6'],b);ret(m,0)
def copy(m):
 r=m.regs();b=z(m,r['r5'])+b'\x00'
 if m.pc==0x101f69c:b=b[:r['r6']].ljust(r['r6'],b'\0')
 m.put(r['r4'],b);ret(m,r['r4'])
class Hooks(dict):
 def get(self,k,default=None):
  if k[1] in (0x101213c,0x101217c):return lambda m:ret(m,0)
  return super().get(k,default)
hooks=Hooks({(0x1012bc4,0x101e4bc):reader,(0x10125a2,0x101e4bc):reader,(0xffe578,0x101e4bc):reader,
 (0x101f684,0xff8868):lambda m:ret(m,len(z(m,m.regs()['r4']))),
 (0x101f69c,0x11000000):copy,(0xffe696,0xff8898):copy})
def setup(m):
 m.put(STACK-0x4000,bytes(0x4000));m.put(STACK+16,p(1)+p(out)+p(out+0x100));m.put(0x10d7148,p(0x11000000))
 m.put(out,bytes(0x104))
def run(key):
 global reads
 reads=[];m=Probe(rom);m.visited=[]
 try:m.run(b'',entry=0xffe410,setup=setup,abi={'r4':0,'r5':0xffffffff,'r6':key,'r7':2},budget=50000,call_hooks=hooks,allowed=(0xfd1000,0xfd1000+len(rom)-2))
 except (ValueError,AssertionError) as e:boundary=repr(e)
 else:boundary=None
 buf=m.read(out,68);n=int.from_bytes(m.read(out+0x100,4),'little')
 return dict(input_key=key,reads=reads,pc=hex(m.pc),boundary=boundary,result=m.regs()['r0'],n=n,output_u32=struct.unpack_from('<II',buf),output_words=list(struct.unpack('<17I',buf)),tail=list(map(hex,m.visited[-18:])),PR=hex(m.regs()['PR']))
def city(actual):
 global reads
 assert actual['n']==1 and actual['result']==0 and not actual['boundary']
 k=actual['output_u32'][1]
 reads=[];m=Probe(rom);m.visited=[]
 try:m.run(b'',entry=0xfff6f0,setup=lambda m:(setup(m),m.put(STACK+16,p(out)+p(out+0x100))),abi={'r4':0,'r5':k,'r6':2,'r7':1},budget=50000,call_hooks=hooks,allowed=(0xfd1000,0xfd1000+len(rom)-2))
 except (ValueError,AssertionError) as e:boundary=repr(e)
 else:boundary=None
 buf=m.read(out,60)
 return dict(input_rd_plus4=k,reads=reads,pc=hex(m.pc),boundary=boundary,result=m.regs()['r0'],n=int.from_bytes(m.read(out+0x100,4),'little'),output_id=int.from_bytes(buf[:4],'little'),label=buf[20:57].split(b'\0')[0].decode('cp1250',errors='replace'),tail=list(map(hex,m.visited[-18:])),PR=hex(m.regs()['PR']))
assert sha(evidence.read_bytes())==EXPECTED_CONTROL
assert sha(raw) in ALLOWED_RD
assert sha(cty_file)=='99719c98ab982b13aa3bb7ebf1d12a5edde04413828303e33cd22193c88eda07'
assert not sources['hardware'] and not sources['registration']
results=[]
for source in sources['cases']:
 assert source['level']=='NATIVE_HOST_ADAPTED'
 key=source['road']['road_id']
 assert 0<=key<count
 actual=run(key)
 assert [(r['resource'],r['offset'],r['size']) for r in actual['reads']]==[(0,0,94),(0,94+60*key,60)]
 district=city(actual)
 assert actual['output_u32']==(key,source['city']['city_id'])
 assert district['result']==0 and district['n']==1 and district['label']==source['city']['name']
 assert district['output_id']==source['city']['city_id']
 results.append(dict(input=source['inputs'],road=source['road']['name'],rd=actual,cty=district))
print(json.dumps(dict(native_trace=sha(evidence.read_bytes()),nav_sha=sha(rom),rd_sha=sha(raw),
 cty_sha=sha(cty_file),scope='Host relays NaviDB selected ordinal to original RD/CTY readers. No native dispatch, registration, projection, S8 or driving.',
 results=results),indent=2))
