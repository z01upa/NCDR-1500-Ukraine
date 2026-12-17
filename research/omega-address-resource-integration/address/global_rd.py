"""Detached single-region RD/CTY and RT/RL identity, not OEM search."""
import json,struct,sys
from pathlib import Path
from global_prefix import build,check
from pair import context,bind,sha,need,audit,roads,parts,inflate,read,SRC
from rebind import CANDIDATE
from ncdr_mac.zip1 import decode_bytes

def stock(p):
    rd=p.read_bytes()
    rl,iof=[decode_bytes(p.with_name(p.stem+'Z.'+x).read_bytes())[1] for x in ('RL','IOF')]
    kind,n,extent=struct.unpack_from('<HII',rd,84)
    r,i=[struct.unpack_from('<I',a,86)[0] for a in (rl,iof)]
    need((kind,extent,len(rd))==(4,94+n*60,94+n*60) and len(rl)==94+61*r and len(iof)==94+6*i,'original extents')
    ids=set(); exact=0; alias=0; cross=0
    for pos in range(94,len(rl),61):
        k=int.from_bytes(rl[pos:pos+4],'little')
        need(k<n and k<i,'original RL reference range')
        ids.add(k)
        name1=rd[118+k*60:154+k*60].partition(b'\0')[0]
        name2=rl[pos+7:pos+53].partition(b'\0')[0]
        exact+=name1==name2
        alias+=name1!=name2
    # Index positions are structurally interchangeable for joins, not proof of
    # independent shared semantic identity without native callback evidence.
    return dict(rd_rows=n,iof_rows=i,rl_rows=r,unique_foreign_ordinals=len(ids),
                rd_rl_equal_names=exact,rd_rl_different_names=alias)

def readback(rt,rl,rd,cty,keys,desc):
    r=check(rt,rl,keys)
    audit(rd,cty,desc)
    _,names=decode_bytes(rl)
    for i,k in enumerate(keys):
        p=94+61*i
        j=int.from_bytes(names[p:p+4],'little')
        need(0<=j<len(keys) and rd[118+j*60:154+j*60]==k.ljust(36,b'\0'),'physical RL to RD mismatch')
        need(int.from_bytes(rd[94+j*60:98+j*60],'little')==0,'RD to CTY mismatch')
    return r

def main(base,mp,ledger,index,output,*refs):
    raw=index.read_bytes(); pinned=mp.read_bytes()
    need(sha(raw)=='4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344','source index')
    need(sha(pinned)==CANDIDATE,'MP0 pin')
    env=json.loads(ledger.read_bytes()); data=env['physical_binding']; rows=data['private_occurrence_rows']
    need(env['candidate_sha256']==CANDIDATE and sha(json.dumps([CANDIDATE,SRC,rows],separators=(',',':')).encode())==data['binding_sha256']=='f5742cd359ecb42d4788f3234268bada03b63770dc38e9889b1877dd63099f3a','migrated source/physical ledger')
    lookup={(r[0],r[1]):r for r in rows}
    need(len(lookup)==len(rows)==109611,'dedup ledger')
    extent,old,_=context(base)
    orig=json.loads(raw)['index']; labels=sorted(orig)
    provenance={x:orig[x][2] for x in labels}
    for refs_ in provenance.values():
        for seq in refs_.values():
            for w,j,_ in seq:
                a,b=old[w,j],lookup[w,j]
                need(a[:5]==b[:5] and a[7:]==b[7:],'geometry/source identity drift')
    _,blocks,_,streams=parts(pinned)
    gs=[read(inflate(s,x[5])) for s,x in zip(streams,blocks,strict=True)]
    desc,n,phys=bind((extent,lookup,gs),labels,provenance)
    keys=[x.encode('ascii') for x in labels]
    def produce():
        # From global provenance and the graph read above, never copying an RD shard.
        desc,_,_=bind((extent,lookup,gs),labels,provenance)
        rt,rl=build(keys)
        d=roads.encode(desc)
        return rt,rl,d['EU.RD'],d['EUZ.CTY']
    payload=produce()
    need(payload==produce(),'repeat build drift')
    check_data=readback(*payload,keys,desc)
    corrupt=bytearray(payload[2]);corrupt[118]^=1
    drift=bytearray(payload[2]);drift[102]^=1
    for rd in (bytes(corrupt),bytes(drift),payload[2][:-1]):
        try:readback(*payload[:2],rd,payload[3],keys,desc)
        except ValueError:pass
        else:raise ValueError('negative accepted')
    need(output.name.endswith('.DETACHED_ADDRESS_ONLY'),'detached output required')
    output.mkdir()
    out={f'GLOBAL.NON_DRIVABLE.{x}lab': b for x,b in zip(('rt','rl','rd','cty'),payload)}
    for p,b in out.items():(output/p).write_bytes(b)
    print(json.dumps(dict(candidate=CANDIDATE,refs={p.stem:stock(p) for p in refs},readback=check_data,
                          global_rd=2548,physical_s5_checked=phys,source_segments=n,
                          s8_entries=sum(g['index'][8][1] for g in gs),repeat=True,negative_controls=3,
                          files={p:sha(b) for p,b in out.items()},native=False,status='NO_GO',
                          scope='RD and CTY laboratory anchors; unknown fields are placeholders; no IOF/IL or native search'),indent=2))
if __name__=='__main__':main(*map(Path,sys.argv[1:]))
