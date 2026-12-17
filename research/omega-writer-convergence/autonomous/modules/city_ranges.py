"""Independently prove physical partitions and observe cross-city aliases."""
import collections,json,struct,sys,hashlib
from pathlib import Path
from ncdr_mac.zip1 import decode_bytes

def check(cl,rt,rl,rd,cty):
    def need(ok,hint):
        if not ok: raise ValueError(hint)
    def rows(data,kind,width):
        k,n,e=struct.unpack_from('<HII',data,84)
        need(k==kind and (len(data)-94)%width==0,'fixed extent')
        count=(len(data)-94)//width
        need(n==count,'fixed count')
        return count
    cc=rows(cty,3,178); rc=rows(rd,4,60); lc=rows(rl,21,61)
    roots=collections.defaultdict(set)
    for city,_,entry in struct.iter_unpack('<I36sI',cl[94:]):
        need(city<cc,'CL city outside CTY')
        roots[entry].add(city)
    need(min(roots)==0,'first RT offset')
    rpos=0; citydiff=0; aliased=0; equal=0; maxcities=0; alias_local=0
    for i,j in zip(sorted(roots),sorted(roots)[1:]+[len(rt)-94]):
        cities=roots[i]
        maxcities=max(maxcities,len(cities))
        lo,hi,n=struct.unpack_from('<III',rt,94+i)
        need(lo==rpos and lo<=hi<lc and i+12+n*14==j,'RT/RL section must be contiguous and exhaustive')
        rpos=hi+1
        seen=set()
        for p in range(94+61*lo,94+61*(hi+1),61):
            rid=struct.unpack_from('<I',rl,p)[0]
            need(rid<rc,'RL outside RD')
            city=struct.unpack_from('<I',rd,94+60*rid)[0]
            need(city<cc,'RD city outside CTY')
            citydiff+=(city not in cities)
            alias_local+=(rid in seen)
            seen.add(rid)
    need(rpos==lc,'RL tail outside RT')
    return dict(cty_rows=cc,rd_rows=rc,rl_rows=lc,rt_partitions=len(roots),max_cl_cities_per_rt=maxcities,
                rl_cross_city_rows=citydiff,rl_repeated_rd_within_partition=alias_local)

def load(rd):
    return [decode_bytes(rd.with_name(rd.stem+'Z.'+x).read_bytes())[1] for x in ('CL','RT','RL')]+[rd.read_bytes(),decode_bytes(rd.with_name(rd.stem+'Z.CTY').read_bytes())[1]]
def main(paths):
    *refs,candidate,shard=paths
    reports={}
    loaded={rd.stem:load(rd) for rd in refs}
    lab=[(candidate/("GLOBAL.NON_DRIVABLE."+x+"lab")).read_bytes() for x in ("rt","rl","rd","cty")]
    loaded["947b_detached"]=[decode_bytes((shard/"CL.zip1.synthetic").read_bytes())[1],*(decode_bytes(v)[1] if i!=2 else v for i,v in enumerate(lab))]
    for label,files in loaded.items():
        stats=check(*files)
        stats['logical_hashes']={k:hashlib.sha256(v).hexdigest() for k,v in zip(('CL','RT','RL','RD','CTY'),files)}
        altered=bytearray(files[1])
        struct.pack_into('<I',altered,94,1)
        try: check(files[0],altered,*files[2:])
        except ValueError: pass
        else: raise ValueError('RT offset proof accepted partition gap')
        reports[label]=stats
    print(json.dumps(reports,indent=2))
if __name__=='__main__':main(list(map(Path,sys.argv[1:])))
