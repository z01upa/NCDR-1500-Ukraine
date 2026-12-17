from tools.NCDR225_OEM_DIFFERENTIAL_ORACLE import one,extract
from tools.s4_field_291 import replay
import runpy,io,contextlib,sys,struct,json
from pathlib import Path
rom=extract(Path(sys.argv.pop(1)))
sys.argv.pop(0)
with contextlib.redirect_stdout(io.StringIO()):p=runpy.run_path(sys.argv[0])
g=p['g']
def run(j,side,change=None):
 d=bytearray(g['sections'][5][14*j:14*j+14])
 if change:change(d)
 return bytes.fromhex(one(rom,g,bytes(d),side)['output'])
import hashlib,collections
h=hashlib.sha256(p['raw']).hexdigest()
assert h=='2322d99a5b5a0bb78f56db37f9ac5c2bc5bb0c98dc549a19ef627a4c7ec8a14b'
stats=collections.Counter()
for j in p['cases']:
 for side in (0,1):
  a,b=[i for foreign,i in g['edges'][j]['ends']]
  target,other=(a,b) if side else (b,a)
  def check(out,i):
   k,x,y=struct.unpack_from('<Iii',out,64)
   assert k==i and (x,y)==g['coordinates'][i]
   refs=g['nodes'][i]['refs']
   assert out[83]==len(refs)
   assert list(struct.unpack_from('<'+'I'*len(refs),out,84))==refs
  good=run(j,side)
  check(good,target)
  bad=run(j,side,lambda d:struct.pack_into('<H',d,6 if side else 8,other))
  check(bad,other)
  assert bad[68:76]==good[68:76] and bad[64:68]!=good[64:68]
  stats['different_incidence']+=bad[84:]!=good[84:]
  stats['wrong_target_detected_by_oracle']+=1
  z=run(j,side,lambda d:struct.pack_into('<I',d,10,0))
  stats['unchanged_selector_output_zero_length']+=z==good
print(json.dumps(dict(scope='isolated local endpoint/S4 expansion; host provides side, no route or provider',payload=h,stats=stats,release='NO_GO'),indent=2))
