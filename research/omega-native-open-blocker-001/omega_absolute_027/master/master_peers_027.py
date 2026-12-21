"""Independently read optional relocated physical fields and consume O26 source-only state machine."""
from contextlib import closing,ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib,json,sqlite3,struct
from master_fields_027 import ro,must,pinned,module,READER,P,wiresize,snap
from master_civic_027 import load
def dbfile(b,k,t):
    dest=t/k
    with b.open(k) as f,dest.open('xb') as o:
        while z:=f.read(1<<20):o.write(z)
    return dest
def prove(base,geo,b):
    with TemporaryDirectory() as td,ExitStack() as st:
        t=Path(td);r={};slots=dbfile(b,'MP0.SLOTS',t);ix=st.enter_context(closing(ro(slots)))
        ix.execute('attach database ? as src',(Path(geo).resolve().as_uri()+'?mode=ro&immutable=1',))
        if 'MP0.COPIES' in b.keys():
            m=json.loads(load(b,'MP0.COPY_EDITION'))
            must(m['owner_build_sha256']==b.stat('MP0.BUILD')['sha256'] and m['replicas_sha256']==b.stat('MP0.COPIES')['sha256'] and m['layout'].upper()==b.layout and m['geometry_sha256']==b.geometry_sha256,'wrong copy parent')
            cp=dbfile(b,'MP0.COPIES',t);ix.execute('attach database ? as cp',(cp.resolve().as_uri()+'?mode=ro&immutable=1',))
            reader=module('master_replica_s0',pinned(base,READER));n=0
            ix.execute('create temp table visited(parcel int,slot int,primary key(parcel,slot)) without rowid')
            for page,parcel,s0,s5,nodes in ix.execute('select * from cp.panels order by id'):
                pts,_=reader.s0(s0,nodes)
                rows=ix.execute("""select r.slot,r.neutral_slot,r.key,r.owner_panel,r.owner_slot, ph.key,g.ax,g.ay,g.bx,g.by,u.panel,u.slot
                  from cp.records r left join src.physical ph on ph.parcel=? and ph.slot=r.neutral_slot and ph.copy=1
                  left join src.segments g on g.key=ph.key left join main.s5 u on u.key=r.key where r.panel=? order by r.slot""",(parcel,page))
                for (a,z,w),row in zip(struct.iter_unpack('<HHI',s5),rows,strict=True):
                    slot,neutral,key,owner,ownslot,ref,ax,ay,bx,by,p0,s0slot=row
                    must(key==ref and (owner,ownslot)==(p0,s0slot) and pts[a]==(snap(ax),snap(ay)) and pts[z]==(snap(bx),snap(by)) and w==wiresize(pts[a],pts[z]),'decoded physical replica differs from source/owner')
                    ix.execute('insert into visited values(?,?)',(parcel,neutral));n+=1
            holds=ix.execute('select count(*) from cp.holds').fetchone()[0]
            must(ix.execute('select count(*) from src.physical where copy=1').fetchone()[0]==n+holds,'copy total differs')
            r['replicas']={'source_copy_occurrences':n+holds,'physical_s5_copies':n,'held_copies':holds,'stock_seams':0}
        if 'NAV.LEDGER' in b.keys():
            meta=json.loads(load(b,'NAV.EDITION'));policy=json.loads(load(b,'NAV.POLICY',64<<20))
            topo=json.loads(load(b,'NAV.TOPOLOGY',64<<20));ledger=load(b,'NAV.LEDGER',64<<20)
            must(not policy['coverage'] and not meta['native_encoding'] and meta['road_permissions']==0,'unsupported native/coverage claim')
            mp=json.loads(load(b,'MP0.BUILD'))
            must((meta['source_sha256'],meta['geometry_sha256'])==(mp['source_sha256'],mp['logical_geometry_sha256'])
                 and (meta['machine_sha256'],meta['topology_sha256'],meta['ledger_sha256'])==tuple(b.stat(k)['sha256'] for k in ('NAV.POLICY','NAV.TOPOLOGY','NAV.LEDGER')),'mixed source machine')
            rulemod=module('o26_machine',Path(base)/P/'omega_absolute_026/completion/navigation/semantic_machine_026.py')
            bound=held=0;categories={};closed=0
            for ln in ledger.splitlines():
                v=json.loads(ln);seq=v['ordered_edges']
                must(v['oem_encoding'] is False and v['native_s5_mapping'] is None,'source policy mislabeled as native')
                witness=ix.execute('select tags from src.restrictions where id=?',(v['source_relation'],)).fetchone()
                must(witness and json.loads(witness[0])==v['source_tags'],'ledger disagrees with OSM relation source')
                if not seq:held+=1;continue
                bound+=1
                if all(ix.execute('select 1 from s5 where key=?',(k[:-1],)).fetchone() for k in seq):closed+=1
                cat=(v['source_binding'],v['source_tags'].get('restriction','other').split('_')[0])
                if cat not in categories:
                    case={'schema':'omega025/sequence/1','complete_history':True,'legs':[{'edge':k,'start':0,'end':1000000} for k in seq]}
                    actual=rulemod.evaluate(topo,policy,case)
                    must(actual['status'] in ('HELD','BLOCKED') and not actual['road_permissions'] and not actual['native_route'],'source-only test wrongly grants passage')
                    categories[cat]=actual['status']
            must(bound==meta['bound'] and held==meta['unbound'] and bound+held==ix.execute('select count(*) from src.restrictions').fetchone()[0],'source ledger coverage')
            r['source_semantics']={'bound':bound,'held_unbound':held,'all_legs_have_owner_s5':closed,'sampled_machine_results':{'/'.join(k):v for k,v in categories.items()},'road_permissions':0}
        return r
