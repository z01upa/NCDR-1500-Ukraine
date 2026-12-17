"""Offline one-city integration gate; no registration or disk activation."""
import json, hashlib,struct,sys
from pathlib import Path
from ncdr_mac.zip1 import decode_bytes
from global_prefix import check as check_tree
from city_ranges import check as check_ranges
H=lambda b:hashlib.sha256(b).hexdigest()
def require(ok,why):
    if not ok: raise ValueError(why)
def audit(raw,idx):
    def decode(k):return decode_bytes(raw[k])[1]
    ct,cl,rt,rl,cty=map(decode,('CT','CL','RT','RL','CTY'));rd=raw['RD']
    keys=sorted(x.encode() for x in idx)
    require(struct.unpack_from('<HII',ct,84)==(20,2,122) and len(ct)==122,'CT two-row extent')
    require(list(struct.iter_unpack('<BIBII',ct[94:]))==[(42,1,1,0,1),(75,0,0,0,1)],'CT city branch')
    require(struct.unpack_from('<HII',cl,84)==(19,1,138) and len(cl)==138,'CL city extent')
    require(struct.unpack_from('<I36sI',cl,94)==(0,b'KHARKIV'.ljust(36,b'\0'),0),'CL city or RT pointer')
    require(struct.unpack_from('<I',cty,94)[0]==0 and cty[128:]==b'KHARKIV'.ljust(144,b'\0'),'CTY canonical city')
    ranges=check_ranges(cl,rt,rl,rd,cty)
    tree=check_tree(raw['RT'],raw['RL'],keys)
    seen=set()
    for i,key in enumerate(keys):
        (label,segments),=idx[key.decode()][2].items()
        require(bool(label) and bool(segments),'empty source')
        for w,j,v in segments:
            require((w,j) not in seen and v>0,'source identity collision')
            seen.add((w,j))
        row=rd[94+i*60:154+i*60]
        require(row[24:]==key.ljust(36,b'\0'),'RD key collision or ordinal drift')
        city,unknown,x,y,dx,dy=struct.unpack_from('<IIiiii',row)
        require(city==0 and not unknown and dx>=0 and dy>=0 and bool(dx or dy),'RD invalid bounds/profile')
    return dict(ranges=ranges,tree=tree,unique_source_segments=len(seen),sha256={k:H(v) for k,v in raw.items()})
def main(glob,shard,bounds,index):
    src=index.read_bytes()
    require(H(src)=='4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344','index stale')
    idx=json.loads(src)['index']
    raw={k:(glob/f'GLOBAL.NON_DRIVABLE.{k.lower()}lab').read_bytes() for k in ('RT','RL','CTY')}
    raw.update({k:(shard/f'{k}.zip1.synthetic').read_bytes() for k in ('CT','CL')})
    raw['RD']=bounds.read_bytes()
    require(H(raw['RD'])=='f39594bdcfb71378882372915374cc958f86d48c961fd965f87fb9a65a88b3cb','corrected RD pin')
    result=audit(raw,idx)
    changed=bytearray(raw['RD']); changed[178:214]=changed[118:154]
    wrong=dict(raw,RD=bytes(changed))
    repeated=dict(idx); vals=list(repeated); repeated[vals[1]]=repeated[vals[0]]
    for q,r in ((wrong,idx),(raw,repeated),(dict(raw,RD=(glob/'GLOBAL.NON_DRIVABLE.rdlab').read_bytes()),idx)):
        try:audit(q,r)
        except ValueError:pass
        else:raise ValueError('accepted negative')
    print(json.dumps(dict(**result,negative_controls=3,native=False,status='NO_GO'),indent=2))
if __name__=='__main__': main(*map(Path,sys.argv[1:]))
