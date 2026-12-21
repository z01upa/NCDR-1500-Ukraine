"""Ordinary address/search references only; no access, arrival, S8 or driving implication."""
import hashlib, io, json, sqlite3, struct, tempfile
from pathlib import Path
from contextlib import ExitStack, closing
from master_fields_027 import must,sha,ro
CP={'a':'12ac3261271f6b1c155167764f90b647def1bc9240e4cbb0406dc43328d33b2e','b':'45811ed647f89e966fdd3381c2f66d567f7dc8f7631fc2de85d07083487f1d1b'}
RMAP={'CT.fragment':'CIVIC.CT','CL.fragment':'CIVIC.CL','RT.fragment':'CIVIC.RT','RL.fragment':'CIVIC.RL','civic.sqlite':'CIVIC.INDEX'}
def load(b,k,limit=8<<20):
    size=b.stat(k)['size'];must(size<=limit,'unexpected small resource extent')
    with b.open(k) as f:
        chunks=[]
        while buf:=f.read(1<<20):chunks.append(buf)
    r=b''.join(chunks);must(len(r)==size,'unexpected EOF');return r
def crosscheck(base,b):
    ed=json.loads(load(b,'S7.EDITION'));civ=load(b,'CIVIC.EDITION')
    must(b.stat('CIVIC.EDITION')['sha256']==CP[b.layout.lower()]==ed['civic_manifest_sha256'],'foreign physical civic edition')
    cm=json.loads(civ)
    for nk,k in RMAP.items():must(b.stat(k)['sha256']==cm['file_sha256'][nk],'civic bytes from different witnesses')
    must(ed['geometry_sha256']==b.geometry_sha256 and ed['mp0_manifest_sha256']==b.stat('MP0.BUILD')['sha256'] and ed['layout']==b.layout.lower(),'S7 points to foreign source/layout')
    must(ed['real_s8']==0 and ed['oem_verified'] is False and ed['route_target'] is False,'inappropriate release claim')
    for nk,k in [('S7.fields','S7.FIELDS'),('S7.catalog.json','S7.CATALOG')]:
        must(ed['artifacts'][nk]=={'bytes':b.stat(k)['size'],'sha256':b.stat(k)['sha256']},'S7 references wrong physical bytes')
    table=json.loads(load(b,'S7.CATALOG'))['panels'];CT,CL,RT,RL=[load(b,'CIVIC.'+n) for n in ('CT','CL','RT','RL')]
    import sys
    sys.path.insert(0,str(Path(base)/'research/omega-native-open-blocker-001/omega_absolute_026/completion/resources'))
    import civic_wire_026 as c
    _,_,fix,_,r=c.helpers(base)
    cities=list(struct.iter_unpack('<I36sI',CL));names=tuple(fix.slot(n) for _,n,_ in cities)
    trie=r.trie_read(CT,names);roads=list(struct.iter_unpack('<I3x46s8x',RL))
    rd_names={};rt_coverage=set()
    for i,(city,name,off) in enumerate(cities):
        must(r.lookup(trie,names,fix.slot(name),exact=True)==(i,),'CT trie does not resolve to CL')
        lo,hi,count=struct.unpack_from('<III',RT,off);must(lo<=hi<len(roads),'RT page addresses nonexisting RL')
        segment=roads[lo:hi+1];labels=tuple(fix.slot(n) for _,n in segment)
        rr=r.trie_read(RT[off+12:off+12+14*count],labels)
        for j,(rd,n) in enumerate(segment):
            must(j in r.lookup(rr,labels,labels[j],exact=True) and rd not in rd_names,'RL/RT name or RD ownership')
            rd_names[rd]=(city,labels[j]);rt_coverage.add(lo+j)
    must(len(rt_coverage)==len(roads),'RL rows unreachable from CT/CL/RT')
    with tempfile.TemporaryDirectory() as t:
        q=Path(t)/'slots'; 
        with b.open('MP0.SLOTS') as f,q.open('xb') as o:
            while z:=f.read(1<<20):o.write(z)
        with closing(ro(q)) as db,b.open('S7.FIELDS') as fields:
            db.execute('create temp table logical(k text primary key,r int not null) without rowid')
            off=0;last=-1;used=set()
            for panel,begin,n in table:
                must(panel>last and begin==off and n>0,'S7 panel order/extent')
                prev=-1;last=panel;page=dict(db.execute('select slot,key from s5 where panel=?',(panel,)))
                for _ in range(n):
                    p,mode,owner=struct.unpack('<HBI',fields.read(7));off+=7
                    must(mode==0 and p in page and owner in rd_names and prev<p,'bad S7 physical slot/owner/mode/order')
                    db.execute('insert into logical values(?,?)',(page[p],owner));used.add(owner);prev=p
            must(not fields.read(1) and off//7==ed['emitted_s7'],'extent total')
            # Same unambiguous, sorted JSON representation as the authority ledger.
            h=hashlib.sha256(b'[');ix=0
            for k,rd in db.execute('select k,r from logical order by k'):
                h.update((b',' if ix else b'')+json.dumps([k,rd],separators=(',',':'),ensure_ascii=False).encode());ix+=1
            h.update(b']\n');signature=h.hexdigest();must(signature==ed['logical_sha256'],'decoded S7/RD ledger differs')
    return {'ct_cl_domains':len(cities),'rt_rl_roads':len(roads),'distinct_named_rd_with_current_physical_s7':len(used),'s7_to_physical_s5':ix,'semantic_sha256':signature,'civic_edition_provenance':'PINNED_026','vehicle_access_proven':False,'s8':0}

def search_view(base,b,city,street,house=None,png=None):
    """Name -> CT/CL/RT/RL -> source RD -> sparse S7 -> emitted S5 -> S0 -> viewport.
    If an address identity is found, the viewport is for the STREET, not for the house.
    """
    import sys
    from master_fields_027 import module,pinned,READER
    from factory_027 import viewport
    sys.path.insert(0,str(Path(base)/'research/omega-native-open-blocker-001/omega_absolute_026/completion/resources'))
    import civic_wire_026 as c
    ed=json.loads(load(b,'S7.EDITION'));civicpin=b.stat('CIVIC.EDITION')['sha256']
    must(ed['civic_manifest_sha256']==civicpin==CP[b.layout.lower()] and ed['mp0_manifest_sha256']==b.stat('MP0.BUILD')['sha256'] and ed['geometry_sha256']==b.geometry_sha256,'mixed street/geometry editions')
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);cc=tmp/'civic';cc.mkdir()
        for f,k in {**RMAP,'MANIFEST.json':'CIVIC.EDITION'}.items():(cc/f).write_bytes(load(b,k))
        with closing(c.Catalogue(base,cc,civicpin)) as cat:
            results=cat.search(city,street,house)
        rds={v['historic_rd'] for v in results};pick=None;n=0
        if rds:
            idx=tmp/'slots'
            with b.open('MP0.SLOTS') as f,idx.open('xb') as o:
                while z:=f.read(1<<20):o.write(z)
            R=module('o27_search_s0reader',pinned(base,READER))
            with closing(ro(idx)) as db,b.open('S7.FIELDS') as s7:
                for panel,begin,count in json.loads(load(b,'S7.CATALOG'))['panels']:
                    s7.seek(begin)
                    for slot,mode,owner in struct.iter_unpack('<HBI',s7.read(count*7)):
                        if owner not in rds:continue
                        must(mode==0,'unknown name mode')
                        row=db.execute('select key from s5 where panel=? and slot=?',(panel,slot)).fetchone();must(row,'dangling S7')
                        n+=1
                        if pick is None or row[0]<pick[0]:pick=(row[0],panel,slot)
                if pick:
                    _,p,i=pick
                    s0off,z,s5off,sz=db.execute('select s0off,s0size,s5off,s5size from panels where panel=?',(p,)).fetchone()
                    num=db.execute('select count(*) from s0 where panel=?',(p,)).fetchone()[0]
                    with b.open('MP0.S0') as f0,b.open('MP0.S5') as f5:
                        f0.seek(s0off);points,_=R.s0(f0.read(z),num)
                        must(8*(i+1)<=sz,'S5 outside panel');f5.seek(s5off+8*i);a,v,_=struct.unpack('<HHI',f5.read(8))
                    x,y=[(l+r)//2 for l,r in zip(points[a],points[v])]
                    view=viewport(b,(x-128,y-128,x+128,y+128),png)
                else:view=None
        else:view=None
        return dict(scope='OFFLINE_STREET_DISPLAY_ONLY',query_matched=bool(results) and (b.profile=='h26' or n>0),historical_civic_match=bool(results),address_claims_scope='ARCHIVED_H26',current_civic_claims_verified=False,distinct_historical_rd=len(rds),
            civic_source_claims=len(results),linked_physical_s7_s5=n,road_viewport=view,
            claims_not_arrival_points=True,vehicle_access_confirmed=False,real_s8=0,native_Atlas=False)
