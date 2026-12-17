"""Pinned original CD_7184 Delft IOF explicit/implicit stationary controls."""
import json,sys,struct,hashlib
from pathlib import Path
from optical_paths import read_image
from stationary import contract
from native_address import run,decode_bytes
def need(v,m):
    if not v:raise ValueError(m)
def main(iso,module,prior):
    c=contract(iso); d=read_image(iso); raw={}
    with iso.open('rb') as f:
        for k in ('CT','CL','RT','RL','IOF','IL'):
            node=d['nodes']['/DB/BNLZ.'+k];f.seek(2048*node['lba'])
            raw[k]=f.read(node['size'])
            need(node['kind']=='file' and len(raw[k])==node['size'],'extent')
        f.seek(0);need(hashlib.file_digest(f,'sha256').hexdigest()==c['iso_sha256'],'image changed')
    old=json.loads(prior.read_bytes())
    need(old['control']==c,'different original')
    street={k:raw[k] for k in ('CT','CL','RT','RL')}
    hashes={k:hashlib.sha256(v).hexdigest() for k,v in raw.items()}
    explicit,=[x for x in old['cases'] if x['road']['name']=='OUDE DELFT']
    implicit=run(module,street,'DELFT','BAGIJNH')
    need(all(x['city']['city_id']==19007 and x['input_sha256']=={k:hashes[k] for k in street} for x in (explicit,implicit)),'unbound name selection')
    a,b=[x['road']['road_id'] for x in (explicit,implicit)]
    need((a,b)==(357959,357935) and implicit['road']['name']=='BAGIJNHOF','wrong ordinal')
    iof,il=[decode_bytes(raw[x])[1] for x in ('IOF','IL')]
    rec=struct.Struct('<IH')
    off,count=rec.unpack_from(iof,94+6*a)
    ip,mode=rec.unpack_from(iof,94+6*b)
    need(off>=94 and count==24 and ip==0 and mode==0x8002,'wrong differential')
    end=min(o for o,m in rec.iter_unpack(iof[94:]) if o>off and not (m&0x8000))
    p=off; matches=[]
    for n in range(count):
        need(p+11<end,'record outside explicit group')
        j=il.find(bytes(1),p+11,end)
        need(j>=0,'unterminated contents')
        target=struct.unpack_from('<I',il,p)[0]
        if target==b:matches.append(dict(offset=p,record=n,target=target,label=il[p+11:j].decode('cp1252')))
        p=j+1
    need(p==end and len(matches)==1 and matches[0]['label']=='BAGIJN HOF','explicit group mismatch')
    print(json.dumps(dict(control=c,sha256=hashes,explicit=dict(name='OUDE DELFT',rd_id=a,offset=off,end=end,rows=count),
                          implicit=dict(name='BAGIJNHOF',rd_id=b,pointer=ip,packed_mode=mode),
                          crossing=matches[0],name_reader_new_trace=dict(level=implicit["level"],inputs=implicit["inputs"],input_sha256=implicit["input_sha256"],city_id=implicit["city"]["city_id"],road_id=implicit["road"]["road_id"]),
                          scope='structure and isolated native city/street name selection; not native intersection discovery',native_accepted=False,status='NO_GO'),indent=2))
if __name__=='__main__':main(*map(Path,sys.argv[1:]))
