"""Stream a lossless ledger of *selected* source-policy clauses and ordered members."""
from contextlib import closing
import hashlib,json,os,sqlite3,tempfile
from pathlib import Path
def canon(x):return (json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False)+'\n').encode()
def rows(db):
    with closing(sqlite3.connect(Path(db).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as c:
        m=dict(c.execute('select k,v from meta'))
        if m['schema']!='omega025-neutral/v1':raise ValueError('geometry ABI')
        yield {'schema':'omega025-source-policy/1','scope':'selected geometry only','permission':'WITHHELD','profile':m['profile'],'geometry_sha256':m['geometry_sha256']}
        for k,i,rule,v,d in c.execute('select kind,id,rule,value,disposition from policies order by kind,id,rule'):
            yield {'type':'tag','owner':[k,i],'key':rule,'value':v,'disposition':d}
        for rid,j in c.execute('select id,tags from restrictions order by id'):
            ms=list(c.execute('select ordinal,kind,id,role,state from members where relation_id=? order by ordinal',(rid,)))
            if [x[0] for x in ms]!=list(range(len(ms))):raise ValueError('non-contiguous source history')
            yield {'type':'restriction','id':rid,'tags':json.loads(j),'members':ms,'encoding':'NOT_OEM','permission':'WITHHELD'}
        for r in c.execute('select kind,object_id,reason,detail from issues order by kind,object_id,reason'):
            yield {'type':'geometry_gap','owner':r[:2],'reason':r[2],'detail':json.loads(r[3])}
def build(db,out):
    out=Path(out)
    if os.path.lexists(out):raise FileExistsError(out)
    with tempfile.TemporaryDirectory(dir=out.parent) as t:
        p=Path(t)/'ledger';h=hashlib.sha256();n=0
        with p.open('xb') as f:
            for obj in rows(db):
                b=canon(obj);f.write(b);h.update(b);n+=1
            f.flush();os.fsync(f.fileno())
        os.link(p,out)
    return {'sha256':h.hexdigest(),'rows':n,'native_permissions':0}
def verify(db,path):
    h=hashlib.sha256();n=0
    with Path(path).open('rb') as f:
        for r in rows(db):
            expected=canon(r);actual=f.read(len(expected))
            if expected!=actual:raise ValueError('source policy divergence at row '+str(n))
            n+=1;h.update(actual)
        if f.read(1):raise ValueError('trailing policy material')
    return {'sha256':h.hexdigest(),'replayed_rows':n,'native_permissions':0}
