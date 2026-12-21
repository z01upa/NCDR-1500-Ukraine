"""Count structurally connected three-occurrence controls across H26 reciprocal copies; no route generation."""
import argparse,collections,hashlib,json,sys
from pathlib import Path
from topology_oracle_028 import physical_join
from fea_container_028 import sealed,need,STAGES
def run(repo,cross,mp0,pin):
    sealed(cross,'1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7');sealed(mp0,pin)
    sys.path.insert(0,str(Path(repo)/STAGES/'map_factory_002'));from h26_metric_readback import parse_mp0
    pages=parse_mp0(Path(mp0).read_bytes(),2976).parcels;rows=json.loads(Path(cross).read_bytes())['records']
    byloc={};pairs=[];total=0
    for w,o,a,b,f,h0,h1,cp in rows:
        options=[]
        for p,i,end0,end1 in cp:
            e=pages[p].edges[i];need(e.ends==(tuple(end0),tuple(end1)) and (p,i) not in byloc,'typed sidecar or duplicate key')
            ends=e.ends if f else e.ends[::-1]
            options.append(tuple(None if ext else (p,j) for ext,j in ends))
        arm=(a,b,options)
        for p,i,*rest in cp:byloc[p,i]=arm
        if len(cp)==2:pairs.append((arm,cp))
        total+=len(cp)
    def flip(leg):a,b,opts=leg;return b,a,[(e,s) for s,e in opts]
    c=collections.Counter();out=hashlib.sha256()
    for arm,cp in pairs:
        a,b,opts=arm;need(len(opts)==2 and all(sum(k is None for k in opt)==1 for opt in opts),'asymmetric reciprocal copies')
        def neighbor(endpoint,start):
            arr=[]
            for side,(p,i,raw0,raw1) in zip(opts,cp):
                pt=side[not start]
                if pt is None:continue
                for eid in sorted(pages[p].heads[pt[1]]):
                    if eid==i:continue
                    other=byloc[p,eid];other=other if other[int(start)]==endpoint else flip(other)
                    need(other[int(start)]==endpoint,'typed neighboring arm disagrees')
                    arr.append(other)
            return arr
        before=neighbor(a,True);after=neighbor(b,False)
        if not before or not after:c['no_distinct_local_neighbor_both_ends']+=1;continue
        sample=(before[0],arm,after[0]);r,sw=physical_join(sample);need((r,sw)==('TYPED_AND_LOCAL_S4',1),'copy pair failed structural switch')
        r2,sw2=physical_join([flip(x) for x in reversed(sample)]);need((r2,sw2)==(r,sw),'reverse not equivalent')
        for opt in opts:
            reduced=(a,b,[opt]);got,_=physical_join((sample[0],reduced,sample[-1]));need(got!='TYPED_AND_LOCAL_S4','one missing copy falsely joined')
        c['both_orientations_with_reciprocal_copy']+=1;c['removed_one_copy_negative']+=2
        out.update(json.dumps([a,b,opts],separators=(',',':')).encode()+b'\n')
    return dict(physical_s5=total,historical_reciprocal_pairs=len(pairs),counts=dict(c),witness_set_sha256=out.hexdigest(),mp0_sha256=pin,stock_seam_contract_proven=False,native_permissions_added=0,scope='Controlled geometric incidence only. Neighbor arms selected structurally, not from turn permissions. Bidirectional test does not grant either traversal.')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','crosswalk','mp0','sha'):p.add_argument(k)
    print(json.dumps(run(*vars(p.parse_args()).values()),indent=2,sort_keys=True))
