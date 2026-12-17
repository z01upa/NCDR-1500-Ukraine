"""Bind each detached address shard locally; never concatenate ordinals."""
from pair import *

def run_shards(base,index,target):
    raw=index.read_bytes()
    obj=json.loads(raw)
    ctx=context(base)
    target.mkdir()
    reports=[]
    for h,hashes in enumerate(obj['parts']):
        for ext,pin in hashes.items():
            need(ext in ('CT','CL','RT','RL') and sha((index.parent/str(h)/(ext+'.zip1.synthetic')).read_bytes())==pin,'parent hash')
        labels=[k for k,(part,i,p) in sorted(obj['index'].items()) if part==str(h)]
        need([obj['index'][k][1] for k in labels]==list(range(len(labels))),'ordinal mismatch')
        desc,n,m=bind(ctx,labels,{k:obj['index'][k][2] for k in labels})
        data=roads.encode(desc)
        rd,cty=[target/(str(h)+'.'+k+'.lab') for k in ('RD','CTY')]
        rd.write_bytes(data['EU.RD']);cty.write_bytes(data['EUZ.CTY'])
        a,b=rd.read_bytes(),cty.read_bytes()
        audit(a,b,desc)
        need(roads.encode(desc)=={'EU.RD':a,'EUZ.CTY':b},'unstable')
        for x,y in ((a[:-1],b),(a,b[:-1]),(a+b'0',b),(a[:102]+bytes(8)+a[110:],b)):
            try:audit(x,y,desc)
            except ValueError:pass
            else:raise RuntimeError('mutation accepted')
        reports.append(dict(shard=h,labels=len(labels),segments=n,physical=m,RD=sha(a),CTY=sha(b)))
    totals={k:sum(r[k] for r in reports) for k in ('labels','physical','segments')}
    unique={(w,j) for _,_,q in obj['index'].values() for rows in q.values() for w,j,v in rows}
    need(len(unique)==totals['segments'] and totals['labels']==len(obj['index']),'incomplete or duplicated shards')
    print(json.dumps(dict(release='NO_GO',scope='Detached shard-local RD and CTY; unknown fields zero; no S8, IOF, IL, registration or activation',mp0_sha256=BASE,index_sha256=sha(raw),shards=reports,totals=totals,mutations_rejected=4*len(reports)),indent=2))
if __name__=='__main__':run_shards(*map(Path,sys.argv[1:]))
