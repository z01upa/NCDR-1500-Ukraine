"""Private H26 civic lookup: source address -> historical authored RD via ordinary search bodies.
No complete OEM resource, house-number wire encoding, S8, vehicle destination or media.
"""
import argparse,collections,hashlib,json,os,sqlite3,struct,sys,tempfile,zipfile
from contextlib import closing
from pathlib import Path
D=Path('research/omega-native-open-blocker-001')
def must(x,msg):
    if not x: raise ValueError(msg)
def helpers(repo):
    sys.path[:0]=[str(Path(repo)/D/k) for k in ('omega_absolute_011/resources','omega_absolute_026/resources')]
    import author_address_index_011 as a, resource_terms_026 as t, wire_binding_026 as w
    wr,rd=t.helpers()
    return a,t,w,wr,rd
def asjson(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def pin(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def project(repo,archive):
    a,t,w,_,_=helpers(repo)
    must(pin(archive)==a.H26,'wrong H26 input edition')
    with zipfile.ZipFile(archive) as z:
        cw=json.loads(z.read('FINAL-CROSSWALK.private.json'))['records']
        m=z.read('disabled/DUAL.NON_DRIVABLE.mp0lab')
        _,rb=w.body(z.read('disabled/DUAL.NON_DRIVABLE.rdlogical'),4,60)
    data=a.read_h26(Path(archive),{row[0] for row in cw})
    rings,_=a.boundaries(Path(repo),data); pages={}; literal=collections.defaultdict(set); lex={}
    for way,o,na,nb,unused,ha,hb,copies in cw:
        v,nodes,title,road=data.ways[way];must(nodes[o:o+2]==(na,nb),'crosswalk order differs')
        rr=set()
        for p,i,_,_ in copies:
            if p not in pages:pages[p]=w.page(m,p)
            rr.add(pages[p].get(i,(None,None))[1])
        must(len(rr)==1,'inconsistent copies')
        rid=rr.pop()
        if rid is None:continue
        city,attr=struct.unpack_from('<II',rb,rid*60)
        must(road and title and not attr and city in a.CITY_INFO,'wrong RD domain')
        name=w.slot(rb[rid*60+24:rid*60+60]);lex[rid]=(city,name)
        literal[city,a.name_key(title)].add(rid)
    geo=a.Geos(rings)
    records=[]; aliases=set()
    try:
        for c in data.tagged:
            city,rid,num,s=a.case_for(c,data,geo,literal)
            if s=='mapped':
                records.append((city,rid,num,c.kind,c.id,c.version))
                aliases.add((city,a.name_key(c.tags['addr:street']),rid))
    finally:geo.close()
    records.sort()
    h=a.sha(a.canonical(records));must(h=='57ddf8beebe73885a3224b3ca719ac29690eaaa23d698641178da38e45b5550c','historical logical cohort mismatch')
    return a,lex,aliases,records,h
def build(repo,archive,out,layout):
    out=Path(out)
    if out.exists():raise FileExistsError(out)
    must(layout in ('A','B'),'layout')
    a,lex,aliases,rows,h=project(repo,archive)
    _,t,w,wr,rd=helpers(repo); by=collections.defaultdict(set)
    for c,r,*_ in rows:by[c].add((lex[r][1],r))
    cities=sorted(by,key=lambda c:a.CITY_INFO[c][3])
    display=lambda c:a.CITY_INFO[c][3].encode('ascii')
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        stage=Path(td)/'new';stage.mkdir()
        ctree,_=wr.subtree(tuple(map(display,cities)))
        rt=bytearray();rl=bytearray();offset={};base=0
        for c in (cities if layout=='A' else cities[::-1]):
            names=sorted(by[c]);words=tuple(s for s,r in names)
            tree,n=wr.subtree(words); offset[c]=len(rt)
            rt+=struct.pack('<III',base,base+len(words)-1,n)+tree
            for s,r in names:rl+=struct.pack('<I3x46s8x',r,s)
            base+=len(names)
        files={'CT':ctree,'RT':rt,'RL':rl,'CL':b''.join(struct.pack('<I36sI',c,display(c),offset[c]) for c in cities)}
        for name,data in files.items():(stage/(name+'.fragment')).write_bytes(data)
        with closing(sqlite3.connect(stage/'civic.sqlite')) as db:
            db.executescript('create table claim(city,rd,house,kind,id,version,primary key(city,rd,house,kind,id)) without rowid; create table alias(city,source,rd, primary key(city,source,rd)) without rowid;')
            db.executemany('insert into claim values(?,?,?,?,?,?)',rows)
            db.executemany('insert into alias values(?,?,?)',sorted(aliases))
            db.commit()
        manifest={'schema':'omega026-civic-wire/1','layout':layout,'source_sha256':a.SOURCE,'archive_sha256':a.H26,'records_sha256':h,'file_sha256':{p.name:pin(p) for p in sorted(stage.iterdir())},'real_s8':0,'native':False}
        (stage/'MANIFEST.json').write_text(asjson(manifest)+'\n')
        check(repo,stage,pin(stage/'MANIFEST.json'));os.rename(stage,out)
    return manifest
class Catalogue:
    def __init__(self,repo,out,digest):
        self.a,t,w,_,self.r=helpers(repo);root=Path(out)
        must(pin(root/'MANIFEST.json')==digest,'wrong edition')
        m=json.loads((root/'MANIFEST.json').read_bytes());expected={'CT.fragment','CL.fragment','RT.fragment','RL.fragment','civic.sqlite'}
        must(m['schema']=='omega026-civic-wire/1' and m['source_sha256']==self.a.SOURCE and set(m['file_sha256'])==expected and set(p.name for p in root.iterdir())==expected|{'MANIFEST.json'},'wrong scope')
        for f,v in m['file_sha256'].items():must(not (root/f).is_symlink() and pin(root/f)==v,'corrupt member')
        read=lambda role:(root/(role+'.fragment')).read_bytes()
        cl=[(c,w.slot(name),off) for c,name,off in struct.iter_unpack('<I36sI',read('CL'))]
        self.names=tuple(s for c,s,x in cl);self.cities=self.r.trie_read(read('CT'),self.names)
        self.mapping={};self.reverse={};self.city_ids=[]
        rt=read('RT');rl=list(struct.iter_unpack('<I3x46s8x',read('RL')))
        for c,s,off in cl:
            lo,hi,n=struct.unpack_from('<III',rt,off);must(lo<=hi<len(rl),'bad RL extent')
            rr=rl[lo:hi+1];words=tuple(w.slot(v) for i,v in rr);rds=tuple(i for i,v in rr)
            self.mapping[c]=(self.r.trie_read(rt[off+12:off+12+n*14],words),words,rds)
            self.reverse.update({(c,i):v for i,v in zip(rds,words)});self.city_ids.append(c)
        self.db=t.ro(root/'civic.sqlite')
    def close(self):self.db.close()
    def search(self,city,street,house=None):
        aa=self.a
        cityid=aa.SETTLEMENT_ALIASES.get(aa.name_key(city))
        if cityid is None:return []
        s=aa.CITY_INFO[cityid][3].encode()
        match=self.r.lookup(self.cities,self.names,s,exact=True)
        if len(match)!=1 or self.city_ids[match[0]]!=cityid:return []
        nodes,words,ids=self.mapping[cityid];key=aa.name_key(street);labels=set()
        if key and key.isascii():labels.add(key.upper().encode())
        for row, in self.db.execute('select rd from alias where city=? and source=?',(cityid,key)):
            labels.add(self.reverse[cityid,row])
        records=[]
        for rd in sorted({ids[i] for label in labels for i in self.r.lookup(nodes,words,label,exact=True)}):
            q='select house,kind,id,version from claim where city=? and rd=?';params=[cityid,rd]
            if house is not None:q+=' and house=?';params.append(aa.number_key(house))
            for h,k,i,v in self.db.execute(q+' order by house,kind,id',params):
                records.append({'historic_cty':cityid,'historic_rd':rd,'house':h,'kind':k,'id':i,'version':v,'address_identity':'SOURCE_CLAIM','geography':'FROZEN_H26_COVERS','street_membership':'SOURCE_LITERAL_S7_RD_DOMAIN','pedestrian':'UNCONFIRMED','vehicle':'UNCONFIRMED','stop':'UNCONFIRMED','position':'UNCONFIRMED','side':'UNCONFIRMED','oem_address_encoding':'UNCONFIRMED','route_target':False})
        return records
def check(repo,path,digest):
    with closing(Catalogue(repo,path,digest)) as cat:
        groups=list(cat.db.execute('select city,rd,house,count(*) from claim group by city,rd,house'))
        must(all((c,r) in cat.reverse for c,r,_,_ in groups),'claim without physical road')
        return {'claims':sum(n for *_,n in groups),'keys':len(groups),'domains':len(cat.mapping),'rd_slots':len(cat.reverse),'duplicates':sum(n>1 for *_,n in groups)}
def main():
    p=argparse.ArgumentParser();p.add_argument('repo');s=p.add_subparsers(dest='cmd',required=True)
    b=s.add_parser('build');b.add_argument('archive');b.add_argument('out');b.add_argument('layout',choices=['A','B'])
    for name in ('check','search'):
        q=s.add_parser(name);q.add_argument('out');q.add_argument('manifest_sha')
        if name=='search':q.add_argument('city');q.add_argument('street');q.add_argument('--house')
    x=p.parse_args()
    if x.cmd=='build':v=build(x.repo,x.archive,x.out,x.layout)
    elif x.cmd=='check':v=check(x.repo,x.out,x.manifest_sha)
    else:
        with closing(Catalogue(x.repo,x.out,x.manifest_sha)) as cat:v=cat.search(x.city,x.street,x.house)
    print(asjson(v))
if __name__=='__main__':main()
