"""Compare actual detached physical editions by logical source occurrence, not file order."""
import argparse, collections, contextlib, hashlib,json,os,struct
from pathlib import Path
from scale_fields_027 import readonly,sha,verify,must,dump
from replica_fields_027 import attach
def compare(base,geo,a,b):
    a,b=Path(a),Path(b);va=verify(base,geo,a);vb=verify(base,geo,b);must(va['layout']!=vb['layout'],'two physical orderings required')
    d=hashlib.sha256();rekey=0;total=0;changed_s0_slots=0
    with contextlib.closing(readonly(a/'slots.sqlite')) as con, (a/'S5.body').open('rb') as af,(b/'S5.body').open('rb') as bf:
        attach(con,b/'slots.sqlite','z')
        for k,a0,a1,w,pa,sa,za,zs,offa,offb in con.execute('select e.key,e.a,e.b,e.way,e.panel,e.slot,z.panel,z.slot,p.s5off,q.s5off from main.s5 e join z.s5 z using(key,a,b,way) join main.panels p on p.panel=e.panel join z.panels q on q.panel=z.panel order by e.key'):
            ra=os.pread(af.fileno(),8,offa+8*sa);rb=os.pread(bf.fileno(),8,offb+8*zs);must(len(ra)==8 and len(rb)==8 and ra[4:]==rb[4:],'logical stored lengths differ')
            changed_s0_slots+=ra[:4]!=rb[:4];rekey+=(pa,sa)!=(za,zs);total+=1
            kb=k.encode();d.update(struct.pack('<I',len(kb))+kb+struct.pack('<QQQ',w,a0,a1)+ra[4:])
        must(total==va['counts']['s5']==vb['counts']['s5'],'logical partition differs')
        must(not con.execute('select * from main.holds except select * from z.holds limit 1').fetchone() and va['counts']['holds']==vb['counts']['holds'],'holds disagree')
    return dict(profile=va['profile'],source_db_sha256=va['geometry_sha256'],emitted_logical_keys=total,logical_s5_digest=d.hexdigest(),rekeyed_owners=rekey,rows_with_different_endpoint_slots=changed_s0_slots,held=va['counts']['holds'],a=va,b=vb,identical_logical_edges_and_metrics=True,assembly_or_seam_accepted=False)
if __name__=='__main__':
    import sys
    print(dump(compare(*sys.argv[1:])).decode(),end='')
