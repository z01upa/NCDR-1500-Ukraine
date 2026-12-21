"""LAB component-level CAS over immutable EditionSession slices: no duplicate unchanged members.
Works with v2.2 WAL/FULL stores and does not alter legacy slots. The active logical-catalog pin is
separate from (and binds) the producer's physical pack pin. The pack itself is not duplicated.
"""
from contextlib import closing
import hashlib,json,sqlite3
from factory_027 import Bundle,audit,enc,slot,tx
from master_fields_027 import must

def add_blob(db,handle,h,size):
    old=db.execute('select rowid,length(b) from content where h=?',(h,)).fetchone()
    if old:
        must(old[1]==size,'existing content has inconsistent length');return False
    rid=db.execute('insert into content values(?,zeroblob(?))',(h,size)).lastrowid
    sha=hashlib.sha256();count=0
    with db.blobopen('content','b',rid) as blob:
        while block:=handle.read(65536):
            count+=len(block);must(count<=size,'logical stream exceeds declared size')
            sha.update(block);blob.write(block)
    must(count==size and sha.hexdigest()==h,'logical stream pin changed during admission')
    return True
def install(base,geo,root,pin,dbpath):
    qualified=audit(base,geo,root,pin);m=tx(base)
    with Bundle(base,root,pin) as b,closing(m.conn(dbpath)) as db:
        must(db.execute('pragma journal_mode').fetchone()==('wal',),'WAL store required')
        sl=slot(b.profile)+'/members'
        prev=db.execute('select pin from active where slot=?',(sl,)).fetchone()
        index={k:b.stat(k) for k in b.keys()}
        doc={'schema':'ncdr.offline-edition/1','kind':'authored-lab','source_edition_sha256':pin,'profile':b.profile,'geometry_sha256':b.geometry_sha256,'layout':b.layout,
             'scope':'DETACHED_LAB_ONLY','files':[{'key':k,'path':k,'size':i['size'],'sha256':i['sha256']} for k,i in sorted(index.items())]}
        raw=enc(doc);idh=hashlib.sha256(raw).hexdigest();created=[];reused=[]
        db.execute('begin immediate')
        try:
            db.execute('insert or ignore into content values(?,?)',(idh,raw))
            db.execute('insert or ignore into gen values(?,?)',(sl,idh))
            for k,i in sorted(index.items()):
                with b.open(k) as handle:made=add_blob(db,handle,i['sha256'],i['size'])
                (created if made else reused).append(k)
                db.execute('insert or ignore into member values(?,?,?,?)',(sl,idh,k,i['sha256']))
            m.verify(db,sl,idh)
            db.execute('insert or replace into active values(?,?)',(sl,idh));db.commit()
        except BaseException:db.rollback();raise
    return dict(edition_pin=pin,catalog_pin=idh,previous_catalog_pin=prev[0] if prev else None,
                new_members=created,reused_members=reused,new_member_bytes=sum(index[x]['size'] for x in created),
                reused_member_bytes=sum(index[x]['size'] for x in reused),physical='PHYSICAL_NO_GO')
def slice_(base,dbpath,region,pin,key,offset,size):
    sl=slot(region)+'/members';m=tx(base)
    with closing(m.conn(dbpath)) as db:
        db.execute('begin')
        row=db.execute('select a.pin,c.b from active a join content c on c.h=a.pin where a.slot=?',(sl,)).fetchone()
        must(row and hashlib.sha256(row[1]).hexdigest()==row[0],'no or corrupt component catalog')
        d=json.loads(row[1]);must(d['source_edition_sha256']==pin,'stale producer pin')
        state=m.verify(db,sl,row[0])
        loc=db.execute('select c.rowid,length(c.b) from member m join content c using(h) where slot=? and pin=? and name=?',(sl,row[0],key)).fetchone()
        must(loc and 0<=offset<=loc[1] and 0<=size<=min(65536,loc[1]-offset),'out of range')
        with db.blobopen('content','b',loc[0],readonly=True) as blob:blob.seek(offset);raw=blob.read(size)
        return dict(profile=region,edition_pin=pin,logical_member=key,offset=offset,bytes=size,hex=raw.hex(),sha256=hashlib.sha256(raw).hexdigest(),scope='LAB')
