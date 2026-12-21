"""Relocate physically attested O27/O29 search incidences into O29 ordinary S5 slot space.
Every emitted seven-byte record is decoded independently against exact source and physical pages.
Produces explicitly detached fields, not a complete dated MP0 or traffic permissions."""
from collections import Counter,defaultdict
from contextlib import closing
import argparse,hashlib,json,os,sqlite3,struct,tempfile
from pathlib import Path
from factory_029 import ro,pin,legacy,enc,need
W=struct.Struct('<HBI')
def metadata(geo,fields,search,phys):
    e=json.loads((search/'EDITION.json').read_bytes());g=pin(geo)
    need(e['schema']=='omega029/multi-owner-street/1' and e['native'] is False and e['s8']==0 and e['release']=='BLOCKER 001 / NO_GO','not a held LAB search edition')
    with closing(ro(phys)) as q:pm=dict(q.execute('select * from meta'))
    need(e['domain']['geometry_sha256']==pm['geometry']==g and e['layout']==pm['layout'] and e['domain']['fields_sha256']==pin(fields/'BUILD.json') and e['domain']['profile']==pm['profile'],'input generations differ')
    for f in ('S7.fragment','S7-spans.json','unicode-source.private.json','RD.NON_DRIVABLE.raw',*[r+'.NON_DRIVABLE.zip1' for r in ('CT','CL','RT','RL','CTY')]):
        need(pin(search/f)==e['files'][f],'resource bytes change: '+f)
    return e,pm
def source_bind(repo,geo,fields,search,phys):
    e,pm=metadata(geo,fields,search,phys);label={};byway={};records={};counts=Counter();rd=(search/'RD.NON_DRIVABLE.raw').read_bytes()
    proof=json.loads((search/'unicode-source.private.json').read_bytes());domain=e['domain'];owners=domain['owners']
    need(struct.unpack_from('<HII',rd,84)==(4,len(proof),len(rd)) and len(rd)==94+60*len(proof),'bad RD envelope')
    with closing(ro(geo)) as s, closing(ro(fields/'slots.sqlite')) as slots:
        for i,(rr,p) in enumerate(zip(struct.iter_unpack('<II4i36s',rd[94:]),proof,strict=True)):
            city,attr,x,y,dx,dy,name=rr;word=name.partition(b'\0')[0]
            need(i==p['author_rd'] and 0<=city<len(owners) and city==p['city_id'] and word and attr==0,'wrong RD owner')
            label[i]=(city,word)
            for wid,en in p['ways']:
                tags=json.loads(s.execute('select tags from ways where id=?',(wid,)).fetchone()[0])
                need(wid not in byway and en.upper().encode()==word and tags['name']==p['source'] and tags['name:en']==en,'wrong alias or duplicate way');byway[wid]=i
        spans=json.loads((search/'S7-spans.json').read_bytes());cursor=0;seen=set()
        with (search/'S7.fragment').open('rb') as f:
            for panel,off,n in spans:
                need(n>0 and panel not in seen and off==cursor,'invalid source span range');seen.add(panel);data=f.read(W.size*n);need(len(data)==W.size*n,'truncated source S7')
                fk={r[0]:(r[1],r[2]) for r in slots.execute('select slot,key,way from s5 where panel=?',(panel,))};prev=-1
                for slot,t,rid in W.iter_unpack(data):
                    key,w=fk[slot];need(t==0 and prev<slot and byway.get(w)==rid and key not in records,'S7 does not belong to source way');prev=slot
                    records[key]=rid;counts[rid]+=1
                cursor+=len(data)
            need(not f.read(1),'unclaimed trailing S7')
        for w,i in byway.items():
            for (key,) in s.execute('select key from segments where way_id=?',(w,)):
                need(records.get(key)==i,'named source edge absent')
    return records,label,counts,e,pm

def execute(repo,geo,fields,search,phys,out):
    repo,geo,fields,search,phys,out=map(Path,(repo,geo,fields,search,phys,out));need(not out.exists() and out.name.endswith('.NON_DRIVABLE'),'fresh LAB destination required')
    wanted,labels,counts,e,pm=source_bind(repo,geo,fields,search,phys)
    L=legacy(repo);pv,reg=L.provider_mod(repo);read=L.import_reader(repo)
    with closing(ro(phys)) as db,closing(ro(geo)) as src,tempfile.TemporaryDirectory(dir=out.parent) as td:
        temp=Path(td);stage=temp/'result';stage.mkdir();fs={k:search/(k+'.NON_DRIVABLE.'+('raw' if k=='RD' else 'zip1')) for k in (*L.ROLES,)}
        mp={k:(path,path.stat().st_size,pin(path)) for k,path in fs.items()}
        bp=reg.pack(repo,temp/'civic.NON_DRIVABLE',pm['profile'],pm['geometry'],pm['layout'],mp)
        with reg.Bundle(repo,temp/'civic.NON_DRIVABLE',bp) as bundle:
            p=pv.Provider(bundle);pins={k:mp[k][2] for k in fs}
            prefix=(search/'RD.NON_DRIVABLE.raw').read_bytes()[:84]
            searchcheck,_=L.search_files(repo,p,pins,counts,labels,prefix)
            with p.open_zip1('CTY',expected_sha256=pins['CTY']) as f:cty=f.read(f.size)
            need(cty[:84]==prefix and struct.unpack_from('<HII',cty,84)==(3,len(e['domain']['owners']),len(cty)),'CTY generation/extent')
            for i,(owner,pad,name,rest) in enumerate(struct.iter_unpack('<I30s76s68s',cty[94:])):
                need(owner==i and not any(pad+rest) and name.rstrip(b'\0').decode('ascii')==e['domain']['owners'][i]['name:en'].upper(),'wrong administrative dictionary')
        buf=stage/'S7.spans';catalog=[];emitted=Counter();held={}
        with buf.open('xb') as f:
            for parcel, in db.execute('select parcel from pages order by parcel'):
                start=f.tell()
                for slot,key in db.execute('select slot,key from slots where parcel=? order by slot',(parcel,)):
                    if key in wanted:f.write(W.pack(slot,0,wanted[key]));emitted[key]+=1
                if f.tell()>start:catalog.append((parcel,start,(f.tell()-start)//7))
        absent=wanted.keys()-emitted.keys()
        if absent:
            # A producer cannot explain a missing ordinary edge by merely inserting a hold record.
            foreign={};collisions=set()
            for pa,pb,a,b,x,y,u,v in src.execute('select p.parcel,c.parcel,s.a,s.b,s.ax,s.ay,s.bx,s.by from physical p join physical c on p.key=c.key and c.copy=1 join segments s on s.key=p.key where p.copy=0'):
                axy=(L.scale(x),L.scale(y));bxy=(L.scale(u),L.scale(v))
                if axy==bxy:continue
                for tag,nid in (((pa,bxy),b),((pb,axy),a)):
                    if foreign.setdefault(tag,nid)!=nid:collisions.add(tag)
            for key in absent:
                pa,pb,x,y,u,v=src.execute('select p.parcel,c.parcel,s.ax,s.ay,s.bx,s.by from segments s join physical p on p.key=s.key and p.copy=0 left join physical c on c.key=s.key and c.copy=1 where s.key=?',(key,)).fetchone()
                axy=(L.scale(x),L.scale(y));bxy=(L.scale(u),L.scale(v))
                expected='COLLAPSED_E5_KEEP_LOGICAL' if axy==bxy else ('HOLD_DISTINCT_FOREIGN_IDS_AT_ONE_S2_XY' if pb is not None and ((pa,bxy) in collisions or (pb,axy) in collisions) else None)
                h=db.execute('select reason from holds where key=?',(key,)).fetchone();need(expected and h==(expected,),'unaccounted or falsely withheld named edge');held[key]=expected
        (stage/'DIRECTORY.json').write_bytes(enc(catalog))
        # Independent source-driven expected multiplicity (from SOURCE.physical, not the S5 writer's "other").
        exp=Counter()
        for k,n in src.execute('select key,count(*) from physical group by key'):
            if k in wanted and k not in held:exp[k]=n
        need(exp==emitted,'missing source copy or physical overcount')
        # Validate the actual emitted file against typed endpoints in physical O29 S0/S2 and the independently quantized source pair.
        h=hashlib.sha256();spans_read=0;seenkeys=set()
        with buf.open('rb') as f:
            for parcel,start,n in json.loads((stage/'DIRECTORY.json').read_bytes()):
                rs=db.execute('select n0,n2,s0,s2,span5,typebits from pages where parcel=?',(parcel,)).fetchone()
                n0,n2,b0,b2,b5,types=rs;xy=(read.xy_section(b0,n0,False),read.xy_section(b2,n2,True));ids=dict(((side,slot),node) for side,slot,node in db.execute('select foreign_bit,slot,node from nodes where parcel=?',(parcel,)))
                slots=dict(db.execute('select slot,key from slots where parcel=?',(parcel,)))
                need(start==f.tell(),'incorrect output offset');body=f.read(n*7);need(len(body)==n*7,'short output')
                prev=-1
                for slot,tag,rid in W.iter_unpack(body):
                    need(slot>prev and tag==0 and rid in labels,'noncanonical output S7');prev=slot;k=slots[slot];need(wanted[k]==rid and k not in held,'wrong dated search link')
                    a,b,x,y,u,v=src.execute('select a,b,ax,ay,bx,by from segments where key=?',(k,)).fetchone();pts=((L.scale(x),L.scale(y)),(L.scale(u),L.scale(v)))
                    sa,sb,metric=struct.unpack_from('<HHI',b5,8*slot);flags=struct.unpack_from('<H',types,2*slot)[0];fa,fb=bool(flags&0x1000),bool(flags&0x2000)
                    need(not (flags&~0x3000) and (ids[fa,sa],ids[fb,sb])==(a,b) and (xy[fa][sa],xy[fb][sb])==pts and metric==L.measured(*pts),'S7→S5→typed endpoint/metric disagreement')
                    seenkeys.add(k);spans_read+=1
            need(not f.read(1) and spans_read==sum(emitted.values()) and seenkeys==set(emitted),'unaccounted output')
        for k,r in sorted(wanted.items()):h.update(enc([k,r,emitted[k],held.get(k)]))
        rr=dict(scope='qualified dated detached S7→S5 ordinary fields; NOT complete MP0',schema='029/relocated-s7/1',profile=pm['profile'],layout=pm['layout'],search_manifest=pin(search/'EDITION.json'),geometry=pin(geo),fields029=pin(phys),physical_pack_pin=bp,ordinary_civic_roles=list(L.ROLES),owners=e['domain']['owners'],cities=searchcheck['physical_cities'],roads=len(labels),source_named_edges=len(wanted),physical_s7=spans_read,physical_s7_reciprocal_copies=spans_read-len(emitted),source_named_held=dict(Counter(held.values())),complete_mp0=False,native=0,route_permissions=0,real_s8=0,logical_sha256=h.hexdigest(),wire_sha256=pin(buf),directory_sha256=pin(stage/'DIRECTORY.json'))
        (stage/'READBACK.json').write_bytes(enc(rr));os.rename(stage,out)
    return rr

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for s in ('repo','geo','fields','search','phys','out'):p.add_argument(s)
    print(json.dumps(execute(**vars(p.parse_args())),sort_keys=True))
