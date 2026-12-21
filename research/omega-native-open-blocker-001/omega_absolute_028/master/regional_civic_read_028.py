"""Reopen actual dated CT/CL/RT/RL/RD/CTY and detached S7 via EditionSession; join to identified OSM ways."""
import argparse, collections,contextlib, hashlib, json, sqlite3, struct
from pathlib import Path
from factory_028 import P,ROLES,check,sh,enc,digest,provider_mod,search_files,scale
from regional_master_028 import conn
def consume(base,geo,fields,edition,out,query=None):
    m=json.loads((edition/'EDITION.json').read_bytes());d=m['domain'];gp=sh(geo)
    check(m['native'] is False and m['s8']==0 and m['release']=='BLOCKER 001 / NO_GO','wrong edition readiness')
    book=json.loads((base/P/'omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json').read_bytes())
    check(gp==d['geometry_sha256'] and gp in {v['sqlite_sha256'] for v in book[d['profile']]['runs']} and sh(fields/'BUILD.json')==d['fields_sha256'],'foreign geometry/fields')
    fs={k:edition/(k+'.NON_DRIVABLE.'+('raw' if k=='RD' else 'zip1')) for k in ROLES}
    fs.update({'S7':edition/'S7.fragment','S7.SPANS':edition/'S7-spans.json','PROVENANCE':edition/'unicode-source.private.json'})
    v,reg=provider_mod(base);members={k:(p,p.stat().st_size,m['files'][p.name]) for k,p in fs.items()}
    pin=reg.pack(base,out,d['profile'],gp,m['layout'],members);layout=m['layout']
    with reg.Bundle(base,out,pin) as b,contextlib.closing(conn(fields/'slots.sqlite')) as db,contextlib.closing(conn(geo)) as g:
        prov=v.Provider(b);hs={k:info[2] for k,info in members.items()}
        def get(k):
            with prov.open_member(k,hs[k]) as f:return f.read()
        db.execute('attach database ? as src',(geo.resolve().as_uri()+'?mode=ro&immutable=1',));provRows=json.loads(get('PROVENANCE'))
        rd=get('RD');count,total=struct.unpack_from('<II',rd,86);check(count==len(provRows) and total==len(rd)==94+60*count and struct.unpack_from('<H',rd,84)[0]==4,'bad RD framing')
        city=d['name:en'].upper().encode('ascii')
        with prov.open_zip1('CTY',expected_sha256=hs['CTY']) as f:
            cty=f.read(f.size);check(cty[:84]==rd[:84] and struct.unpack_from('<HII',cty,84)==(3,1,len(cty)) and cty[94:]==struct.pack('<I30x76s68x',0,city),'wrong municipal dictionary')
        terms={};bound={};rdnames={};xy=collections.defaultdict(list)
        for i,(entry,row) in enumerate(zip(provRows,struct.iter_unpack('<II4i36s',rd[94:]),strict=True)):
            c,attr,x,y,dx,dy,name=row;term=name.partition(b'\0')[0];check(c==attr==0 and entry['author_rd']==i and entry['ways'] and term,'unowned RD')
            terms[i]=(c,term);rdnames[i]=entry['source']
            for wid,english in entry['ways']:
                check(wid not in bound and english.upper().encode('ascii')==term,'ambiguous RD owner')
                tags=json.loads(g.execute('select tags from ways where id=?',(wid,)).fetchone()[0])
                check((tags['name'],tags['name:en'])==(entry['source'],english),'wire alias not attested in exact source')
                bound[wid]=i
        idx=json.loads(get('S7.SPANS'));s7=get('S7');at=0;logical=[];rds=collections.Counter()
        for panel,off,n in idx:
            check(off==at and n>0 and at+7*n<=len(s7),'S7 physical extent')
            tab={row[0]:row[1:] for row in db.execute('select p.slot,p.key,p.way,g.ax,g.ay,g.bx,g.by from s5 p join src.segments g on p.key=g.key and p.way=g.way_id where p.panel=?',(panel,))}
            for slot,tag,i in struct.iter_unpack('<HBI',s7[at:at+7*n]):
                k,w,x,y,X,Y=tab[slot];check(tag==0 and bound[w]==i,'S7 references wrong source street')
                logical.append((k,i));rds[i]+=1;xy[i]+=[(scale(x),scale(y)),(scale(X),scale(Y))]
            at+=7*n
        check(at==len(s7) and len({k for k,_ in logical})==len(logical),'trailing S7 or duplicated logical key')
        for i,points in xy.items():
            x,y=zip(*points);bounds=(min(x),min(y),max(x)-min(x),max(y)-min(y))
            check(struct.unpack_from('<4i',rd,94+60*i+8)==bounds,'RD bounds differ from referenced source')
        proof,names=search_files(base,prov,hs,rds,terms,rd[:84])
        lookup=[i for i,n in rdnames.items() if query is not None and n.casefold()==query.casefold()]
        return dict(profile=d['profile'],layout=layout,search_edition_sha256=sh(edition/'EDITION.json'),provider_pin=pin,source_geometry_sha256=gp,city=d['name'],source_town_relation=d['city_relation'],source_municipality_relation=d['municipality_relation'],
                    incoming_physical_chain=proof,checked_explicit_OSM_aliases=len(bound),typed_s7_source_digest=digest(enc(sorted(logical))),query_match_count=len(lookup),query_s7_hits=sum(rds[i] for i in lookup),native=False,real_s8=0,complete_regional_mp0=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','geometry','fields','edition','new_private_provider_pack'):p.add_argument(k,type=Path)
    p.add_argument('--street');a=p.parse_args();print(json.dumps(consume(a.base,a.geometry,a.fields,a.edition,a.new_private_provider_pack,a.street),sort_keys=True))
