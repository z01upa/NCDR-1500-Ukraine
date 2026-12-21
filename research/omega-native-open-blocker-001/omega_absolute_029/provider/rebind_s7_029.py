"""Rebind real detached S7 ownership from the qualified old physical fields to O29 typed physical slot layouts.
Disk scratch and generated private LAB S7 bytes only; input fields never changed. No complete dated MP0.
"""
import argparse, collections, hashlib, json, os, sqlite3, struct, tempfile
from contextlib import closing,ExitStack
from pathlib import Path
from cross_resource_session_029 import at,need,modules
from dated_provider_029 import enc,hp
def db(p):return sqlite3.connect(Path(p).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
def run(base,oldfields,search,pin,joined,jpin,dest):
    source=search/'EDITION.json';modern=source.exists()
    if not modern: source=search/'S7-EDITION.json'
    need(hp(source)==pin and hp(joined)==jpin and not dest.exists() and dest.name.endswith('.NON_DRIVABLE'),'unqualified source/target')
    m=json.loads(source.read_bytes());f=json.loads((oldfields/'BUILD.json').read_bytes());_,r=modules(base)
    if modern:
        accept,payload,spans='files','S7.fragment','S7-spans.json';d=m['domain']
        need(m['schema']=='omega029/multi-owner-street/1' and m['native'] is False and m['s8']==0 and hp(oldfields/'BUILD.json')==d['fields_sha256'] and d['geometry_sha256']==f['geometry_sha256'],'dated search owner mismatch')
    else:
        accept,payload,spans='artifacts','S7.fields','S7.catalog.json'
        need(m['schema']=='omega027-search-s7/1' and m['oem_verified'] is False and m['real_s8']==0 and hp(oldfields/'BUILD.json')==m['mp0_manifest_sha256'] and f['geometry_sha256']==m['geometry_sha256'],'historic search owner mismatch')
    for n in (payload,spans):
        e=m[accept][n];need(hp(search/n)==(e if modern else e['sha256']),'wrong S7 edition')
    for n in ('slots.sqlite','S0.body','S5.body'):need(hp(oldfields/n)==f['artifacts'][n]['sha256'],'wrong old slot input')
    cats=json.loads((search/spans).read_bytes());cats=cats if modern else cats['panels']
    held=collections.Counter();dig=hashlib.sha256();sp=hashlib.sha256()
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp,ExitStack() as stack:
        tmp=Path(tmp);w=stack.enter_context(closing(sqlite3.connect(tmp/'temp.sqlite')));old=stack.enter_context(closing(db(oldfields/'slots.sqlite')));new=stack.enter_context(closing(db(joined)))
        meta=dict(new.execute('select k,v from meta'))
        need(meta['geometry']==f['geometry_sha256'] and meta['profile']==f['profile'] and meta['scope']=='PARTIAL_NOT_MP0_NON_DRIVABLE','mixed geometry/representation')
        w.executescript('create table src(k text primary key,rd int,a int,b int,ax int,ay int,bx int,by int,len int,hit int default 0);create table dst(p int,s int,k text,rd int,primary key(p,s));')
        oldS0=stack.enter_context((oldfields/'S0.body').open('rb'));oldS5=stack.enter_context((oldfields/'S5.body').open('rb'));oldS7=stack.enter_context((search/payload).open('rb'))
        cursor=0
        for p,offset,num in cats:
            need(offset==cursor and num>0,'invalid source S7 span');cursor+=7*num
            (a0,n0,a5,n5)=old.execute('select s0off,s0size,s5off,s5size from panels where panel=?',(p,)).fetchone()
            qty,=old.execute('select count(*) from s0 where panel=?',(p,)).fetchone()
            xy=r.coords(at(oldS0,a0,n0),qty,True);typed=dict(old.execute('select slot,node from s0 where panel=?',(p,)))
            bb=at(oldS5,a5,n5);labels={s:(k,a,b) for s,k,a,b in old.execute('select slot,key,a,b from s5 where panel=?',(p,))}
            for slot,tag,rd in struct.iter_unpack('<HBI',at(oldS7,offset,7*num)):
                k,a,b=labels[slot];u,v,l=struct.unpack_from('<HHI',bb,8*slot);need(tag==0 and (a,b)==(typed[u],typed[v]),'bad initial ownership')
                w.execute('insert into src(k,rd,a,b,ax,ay,bx,by,len) values(?,?,?,?,?,?,?,?,?)',(k,rd,a,b,*xy[u],*xy[v],l))
        need(oldS7.tell()==(search/payload).stat().st_size,'old S7 trailing data');w.commit()
        copied=0;foreign_ends=0
        for p,n0,n2,s0,s2,span,types in new.execute('select parcel,n0,n2,s0,s2,span5,typebits from pages order by parcel'):
            xy=(r.coords(s0,n0,True),r.coords(s2,n2,False));typed={(side,i):n for side,i,n in new.execute('select foreign_bit,slot,node from nodes where parcel=?',(p,))}
            need(len(span)%8==0 and len(types)==len(span)//4,'bad new span widths')
            for slot,k in new.execute('select slot,key from slots where parcel=? order by slot',(p,)):
                row=w.execute('select rd,a,b,ax,ay,bx,by,len from src where k=?',(k,)).fetchone()
                if row is None:continue
                rd,a,b,ax,ay,bx,by,l=row;u,v,ln=struct.unpack_from('<HHI',span,slot*8);mask,=struct.unpack_from('<H',types,slot*2);aa=(mask>>12)&1;bb=(mask>>13)&1
                need(mask&~0x3000==0 and ((a,b),((ax,ay),(bx,by)),l)==((typed[aa,u],typed[bb,v]),(xy[aa][u],xy[bb][v]),ln),'new typed/coordinate/metric relation differs')
                w.execute('insert into dst values(?,?,?,?)',(p,slot,k,rd));w.execute('update src set hit=hit+1 where k=?',(k,));copied+=1;foreign_ends+=aa+bb
        for k, in w.execute('select k from src where hit=0'):
            row=new.execute('select reason from holds where key=?',(k,)).fetchone();need(row,'unexplained omitted S7');held[row[0]]+=1
        logical=emitted=twins=0
        for k,rd,hit in w.execute('select k,rd,hit from src order by k'):
            logical+=1
            if hit:need(hit in (1,2),'unproven multiplicity');emitted+=1;twins+=int(hit==2)
            dig.update(enc([k,rd,hit])+b'\n')
        stage=tmp/'result';stage.mkdir();directory=[];n=0
        with (stage/'S7.fragment').open('xb') as out:
            for p,slot,k,rd in w.execute('select p,s,k,rd from dst order by p,s'):
                if not directory or directory[-1][0]!=p:directory.append([p,n*7,0])
                directory[-1][2]+=1;out.write(struct.pack('<HBI',slot,0,rd));n+=1
        need(n==copied==emitted+twins,'bad output count')
        with (stage/'S7.fragment').open('rb') as out:
            for p,offset,num in directory:
                ex=list(w.execute('select s,rd from dst where p=? order by s',(p,)));raw=at(out,offset,7*num)
                need([(s,rd) for s,t,rd in struct.iter_unpack('<HBI',raw) if t==0]==ex,'bad output reread')
                sp.update(struct.pack('<I',p)+raw)
        (stage/'S7-spans.json').write_bytes(enc(directory)+b'\n')
        info=dict(profile=f['profile'],source_layout=f['layout'],target_layout=meta['layout'],source_s7_edition=pin,joined_field_sha256=jpin,input_logical_labels=logical,emitted_logical_labels=emitted,held_logical_by_reason=dict(held),emitted_physical_s7_fields=n,additional_copy_labels=twins,typed_foreign_endpoint_occurrences=foreign_ends,nonempty_target_parcels=len(directory),source_key_rd_multiplicity_sha256=dig.hexdigest(),physical_parcel_slot_rd_sha256=sp.hexdigest(),files={x.name:hp(x) for x in stage.iterdir()},complete_mp0=False,native=False,road_permissions=0,scope='New S7 fields in 029 typed physical slot space, including only links with proved persistent key, endpoint identities, actual coordinates and metric. No S5 prefix, complete MP0 or interparcel transition inferred.')
        (stage/'EDITION.json').write_bytes(enc(info)+b'\n');stage.rename(dest);return info
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('base','oldfields','search','source_manifest_pin','joined_029','joined_sha256','out'):p.add_argument(n)
    a=p.parse_args();print(json.dumps(run(Path(a.base),Path(a.oldfields),Path(a.search),a.source_manifest_pin,Path(a.joined_029),a.joined_sha256,Path(a.out)),indent=2,sort_keys=True))
