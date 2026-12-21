"""Join every pinned dated source sequence to actual O27 owner bytes and new typed
boundary-projection bytes. A complete coordinate join is not a turn permission."""
import argparse, collections, contextlib, hashlib, json, sqlite3, struct
from pathlib import Path
from compile_028 import D,fp,ro,sha,js,need
from seam_fields_028 import verify,support
def run(base,geo,owner,seam,ledger,out_private=None):
    owner=Path(owner);mod,n=support(base);check=verify(base,geo,seam,owner)
    need(fp(ledger)=='f5c1460522261f24e0b6fbeec0de5acffd1b66932f07a4e270007539c728dc35' and check['profile']=='multiregion-windows','dated union only')
    nread=n.support('h26');out=collections.Counter();legs=collections.Counter();kinds=collections.Counter()
    digest=hashlib.sha256();q0=(owner/'S0.body').read_bytes();q5=(owner/'S5.body').read_bytes();pcache={}
    private=Path(out_private).open('xb') if out_private else None
    try:
        with contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as db:
            db.execute('attach database ? as o',(ro(owner/'slots.sqlite'),));db.execute('attach database ? as b',(ro(seam),))
            for line in Path(ledger).read_text().splitlines():
                row=json.loads(line);seq=row['ordered_edges'] or []
                need(row['oem_encoding'] is False,'untrusted native promotion')
                evidence=[];last=None;cross=0;hold=0;sig=[];k=row['source_binding']
                for tok in seq:
                    edge,orient=tok[:-1],tok[-1];s=db.execute('select a,b,ax,ay,bx,by from segments where key=?',(edge,)).fetchone();need(s and orient in '+-','bad source edge')
                    a,b,ax,ay,bx,by=s;src,dst=(a,b) if orient=='+' else (b,a);need(last is None or last==src,'broken source ordering');last=dst
                    rec=db.execute('select e.panel,e.slot,e.a,e.b,p.s0off,p.s0size,p.s5off from o.s5 e join o.panels p using(panel) where e.key=?',(edge,)).fetchone()
                    srcxy=(n.e5(ax),n.e5(ay));dstxy=(n.e5(bx),n.e5(by))
                    crosses=(ax//50000,ay//50000)!=(bx//50000,by//50000)
                    if rec is None:
                        need(db.execute('select reason from o.holds where key=?',(edge,)).fetchone(),'missing physical owner classification')
                        evidence.append([tok,'OWNER_HELD']);sig.append('OWNER_HELD');hold+=1;continue
                    p,j,a0,b0,off0,size0,off5=rec;need((a,b)==(a0,b0),'owner orientation')
                    if p not in pcache:
                        count,=db.execute('select count(*) from o.s0 where panel=?',(p,)).fetchone()
                        pcache[p]=nread.xy_section(q0[off0:off0+size0],count,False)
                    i,h,length=struct.unpack_from('<HHI',q5,off5+j*8);need((pcache[p][i],pcache[p][h])==(srcxy,dstxy),'owner coordinates')
                    fields=[]
                    if crosses:
                        cross+=1;fields=list(db.execute('select parcel,slot,other from b.links where key=? order by parcel',(edge,)))
                        if fields:need(len(fields)==2 and fields[0][2]==fields[1][0] and fields[1][2]==fields[0][0],'missing typed peer');sig.append('TYPED_BOUNDARY_GEOMETRY')
                        else:need(db.execute('select why from b.held where key=?',(edge,)).fetchone(),'unaccounted boundary');sig.append('BOUNDARY_HELD');hold+=1
                    else:sig.append('OWNER_GEOMETRY')
                    evidence.append([tok,p,j,length,fields])
                if not seq:status='SOURCE_RULE_UNBOUND'
                elif hold:status='SOURCE_SEQUENCE_WITH_HELD_PHYSICAL_GEOMETRY'
                elif cross:status='SOURCE_SEQUENCE_WITH_VERIFIED_TYPED_BOUNDARY_GEOMETRY'
                else:status='SOURCE_SEQUENCE_WITH_OWNER_GEOMETRY_NO_BOUNDARY'
                out[status]+=1
                if k=='BOUND_ORDERED_VIA_WAY':out['via_way/'+status]+=1
                kinds[k]+=1;legs.update(sig);digest.update(js([row['source_relation'],k,sig]))
                if private:private.write((json.dumps([row['source_relation'],k,evidence,status,'OEM_ENCODING_HELD'],separators=(',',':'))+'\n').encode())
    finally:
        if private:private.close()
    need(sum(kinds.values())==2394 and kinds['BOUND_ORDERED_VIA_WAY']==9 and kinds['BOUND_VIA_NODE']==1290,'all relations')
    return {'schema':'omega028/semantic-physical-geometry-bindings/1','ledger_sha256':fp(ledger),'boundary_artifact':fp(seam),'layout':check['layout'],'bound_rules':1299,'unbound_rules':1095,'rule_states':dict(out),'leg_occurrences':dict(legs),'source_dispositions':dict(kinds),'normalized_evidence_sha256':digest.hexdigest(),'permissions_emitted':0,'native_rule_encodings':0,'reason':'Partial coordinate/type bytes establish where a source arm lies, not which transition, previous history, or access code Siemens accepts. Conditional and vehicle-context fields are not inferred.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(k,type=Path) for k in ('base','geo','owner','seam','ledger')];p.add_argument('--private-evidence',type=Path);a=p.parse_args();print(js(run(a.base,a.geo,a.owner,a.seam,a.ledger,a.private_evidence)).decode(),end='')
