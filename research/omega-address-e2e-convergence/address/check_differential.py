"""Check four output coordinates versus original reader's consumed RD input."""
import json,struct,sys,hashlib
from pathlib import Path
a,b,x,y=(Path(p).read_bytes() for p in sys.argv[1:])
z=[]
for old,new in zip(json.loads(a)['results'],json.loads(b)['results'],strict=True):
    assert old['road']==new['road'] and old['cty']==new['cty']
    assert old['rd']['input_key']==new['rd']['input_key']
    i=new['rd']['input_key']
    v,w=(z['rd']['output_words'] for z in (old,new))
    assert v[:13]==w[:13] and v[13:]!=w[13:]
    for src,out in ((x,v),(y,w)):
        lo,la,dx,dy=struct.unpack_from('<iiii',src,94+60*i+8)
        assert tuple(out[13:])==(lo,la,lo+dx,la+dy)
        assert lo>=0 and la>=0
    z.append(dict(road=old['road'],id=i,point=v[13:],bounds=w[13:]))
assert len(z)==5
print(json.dumps(dict(records=z,scope='unchanged RD reader projects min x/y and delta x/y to bounding corners; no DB CoLocation, projection, registration or hardware proof',
                      sha256=[hashlib.sha256(p).hexdigest() for p in (a,b,x,y)]),indent=2))
