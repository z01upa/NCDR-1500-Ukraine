"""Unified no-neutral-data (CT..RL,TYP,RD, relocated S7,typed S5 spans,S0/S2) query over actual physical bytes.
The S5 prefix is NOT present; typed side words are detached masks, never a fabricated 14-byte record.
"""
from collections import defaultdict
from contextlib import ExitStack,closing
import argparse,hashlib,json,os,struct,tempfile,time
from pathlib import Path
from cross_resource_session_029 import CrossResourceSession,KINDS,modules,at,term,need
from dated_provider_029 import enc,hp
from rebind_s7_029 import db
def pack(base,admitted,pin,source_pin,source_manifest,joined,jpin,reb,rpin,out):
    v,_=modules(base);reg=v.baseline(base);joined,reb,out=map(Path,(joined,reb,out))
    need(hp(joined)==jpin and hp(reb/'EDITION.json')==rpin,'joined fields or rebound edition differs');m=json.loads((reb/'EDITION.json').read_bytes())
    need(m['source_s7_edition']==source_pin and m['joined_field_sha256']==jpin and m['native'] is False and m['complete_mp0'] is False and m['road_permissions']==0 and not m['held_logical_by_reason'],'supported only for fully accounted, no-held issued search subset, non-native')
    with tempfile.TemporaryDirectory(dir=out.parent) as temp,reg.Bundle(base,admitted,pin) as b,closing(db(joined)) as s,ExitStack() as stack:
        td=Path(temp);meta=dict(s.execute('select k,v from meta'))
        need((meta['schema'],meta['profile'],meta['geometry'],meta['layout'],meta['scope'])==('029/typed-mp0-spans/1',b.profile,b.geometry_sha256,b.layout,'PARTIAL_NOT_MP0_NON_DRIVABLE') and m['profile']==b.profile and m['target_layout']==b.layout and m['source_layout']==b.layout,'foreign typed physical group')
        # Source registration is verified at dated admission, not guessed from matching byte lengths.
        with b.open('PANELS.029') as ix:dp=json.load(ix)
        need(hp(source_manifest)==source_pin,'wrong search declaration')
        sd=json.loads(Path(source_manifest).read_bytes());need(hashlib.sha256(enc(sd['domain'])).hexdigest()==dp['domain_stamp'] and sd['layout']==b.layout and sd['domain']['geometry_sha256']==b.geometry_sha256,'source fence lineage differs')
        files={}
        for k in [*KINDS,'TYP']:
            cap=b.bind(k);p=td/k
            with b.open(cap) as src,p.open('xb') as dst:
                while data:=src.read(262144):dst.write(data)
            files[k]=(p,cap.size,cap.sha256)
        for k,n in [('S7','S7.fragment'),('S7.SPANS','S7-spans.json')]:
            p=reb/n;files[k]=(p,p.stat().st_size,m['files'][n])
        keys=['TYPED.S0','TYPED.S2','TYPED.S5.SUFFIX','TYPED.S5.TYPES'];wf=[stack.enter_context((td/k).open('xb')) for k in keys]
        dims=[]
        for parcel,n0,n2,x,y,zz,ww in s.execute('select parcel,n0,n2,s0,s2,span5,typebits from pages order by parcel'):
            need(len(zz)%8==0 and len(ww)==len(zz)//4,'typed wire length')
            pos=[]
            for f,body in zip(wf,(x,y,zz,ww)):pos.extend((f.tell(),len(body)));f.write(body)
            dims.append([parcel,n0,n2,*pos])
        for k,f in zip(keys,wf):f.flush();p=td/k;files[k]=(p,p.stat().st_size,hp(p))
        p=td/'TYPED.DIRECTORY';p.write_bytes(enc({'scope':meta['scope'],'source_fence':dp['domain_stamp'],'search_manifest':source_pin,'fields_pin':jpin,'s7_pin':rpin,'pages':dims}));files['TYPED.DIRECTORY']=(p,p.stat().st_size,hp(p))
        return reg.pack(base,out,b.profile,b.geometry_sha256,b.layout,files)
class TypedCrossResourceSession(CrossResourceSession):
    def __init__(self,base,p):
        super().__init__(base,p)
        try:
            need(self.mp is None and self.literal_typ and self.prefix[16:32].rstrip(b'\0')==b'CITY SEARCH 028','not dated partial city fields')
            def obj(k):
                need(p.bundle.bind(k).size<16<<20,'oversize index')
                with p.open_member(k) as f:return json.load(f)
            d=obj('TYPED.DIRECTORY');need(d['scope']=='PARTIAL_NOT_MP0_NON_DRIVABLE' and self.prefix[32:48].rstrip(b'\0')==('G'+d['source_fence'][:13]).encode(),'wrong typed input contract')
            self.pages={};prev=-1;tails=[0]*4;self.data=[self.stack.enter_context(p.open_member(k)) for k in ('TYPED.S0','TYPED.S2','TYPED.S5.SUFFIX','TYPED.S5.TYPES')]
            for parcel,n0,n2,*dims in d['pages']:
                need(prev<parcel and n0>=0 and n2>=0 and len(dims)==8 and dims[5]%8==0 and dims[7]==dims[5]//4,'bad typed allocation');prev=parcel
                for i,(x,n) in enumerate(zip(dims[::2],dims[1::2])):need(x==tails[i] and n>=0,'typed extent gap');tails[i]+=n
                self.pages[parcel]=(n0,n2,dims)
            for end,f in zip(tails,self.data):f.seek(0,2);need(f.tell()==end,'typed trailing data')
            self.s7=self.stack.enter_context(p.open_member('S7'));sp=obj('S7.SPANS');self.spans={};i=0;last=-1
            for parcel,off,n in sp:need(parcel>last and parcel in self.pages and off==i and n>0,'bad typed S7 spans');self.spans[parcel]=(off,n);i+=7*n;last=parcel
            self.s7.seek(0,2);need(self.s7.tell()==i,'bad S7 extent')
            self.rdpages=None
        except BaseException:self.close();raise
    def rows(self,p):
        at0,n=self.spans[p];previous=-1
        for j,(slot,t,rd) in enumerate(struct.iter_unpack('<HBI',at(self.s7,at0,7*n))):
            need(t==0 and previous<slot<self.pages[p][2][5]//8 and rd<self.count['RD'],'typed search key outside addressable extent');previous=slot;yield j,slot,rd
    def find(self,city,street):
        q=super().find(city,street)
        if not q['match']:return q
        if self.rdpages is None:
            d=defaultdict(list)
            for p in self.spans:
                for rd in {r for j,s,r in self.rows(p)}:d[rd].append(p)
            need(len(d)==self.count['RD'],'unbound typed search owner');self.rdpages=d
        rd=q['match']['rd'];edges=[]
        for p in self.rdpages[rd]:
            n0,n2,b=self.pages[p];local=self.read.coords(at(self.data[0],*b[:2]),n0,True);far=self.read.coords(at(self.data[1],*b[2:4]),n2,False)
            for j,slot,r in self.rows(p):
                if r!=rd:continue
                a,w,metric=struct.unpack('<HHI',at(self.data[2],b[4]+8*slot,8));flags,=struct.unpack('<H',at(self.data[3],b[6]+2*slot,2));need(metric>0 and flags&~0x3000==0,'unsupported typed S5 bit')
                kinds=[bool(flags&(1<<(12+i))) for i in (0,1)]
                xy=[]
                for idx,role in zip((a,w),kinds):
                    pts=far if role else local;need(idx<len(pts),'unsupported endpoint key');xy.append(pts[idx])
                edges.append(dict(parcel=p,s7=j,s5=slot,types=kinds,coords=xy,stored_length=metric))
        xx,yy=zip(*(pt for e in edges for pt in e['coords']));need(q['match']['rd_bbox']==[min(xx),min(yy),max(xx)-min(xx),max(yy)-min(yy)],'dated RD/typed envelope differs')
        q.update(edges=edges,graph_status='TYPED_S7_TO_S0_S2_VIA_PARTIAL_S5',complete_mp0=False,fea_status='NO_GRAPHICS_JOIN');return q
def run_profile(base,root,jroot,sroot,profile,layout):
    tag=profile+'-'+layout;src=json.loads((root/(tag+'.json')).read_bytes());reb=root/('rebound-'+tag+'.NON_DRIVABLE');t=time.monotonic();v,_=modules(base)
    dst=root/('typed-'+tag+'.NON_DRIVABLE');ep=pack(base,root/('dated-'+tag+'.NON_DRIVABLE'),src['pin'],src['externally_supplied_search_pin'],sroot/(tag+'.NON_DRIVABLE')/'EDITION.json',jroot/(tag+'.NON_DRIVABLE.sqlite'),src['new_joined_field_pin'],reb,hp(reb/'EDITION.json'),dst)
    with v.baseline(base).Bundle(base,dst,ep) as b,TypedCrossResourceSession(base,v.Provider(b)) as s:
        cities=[term(at(s.files['CTY'],94+178*i+34,76)).decode() for i in range(s.count['CTY'])];hs=hashlib.sha256();edges=foreign=0
        for i in range(s.count['RD']):
            ci,word=struct.unpack('<I20x36s',at(s.files['RD'],94+60*i,60));txt=term(word).decode();ans=s.find(cities[ci],txt);need(ans['match']['rd']==i,'physical search target mismatch');records=ans['edges'];edges+=len(records);foreign+=sum(sum(r['types']) for r in records)
            hs.update(enc([i,ci,txt,sorted([r['coords'],r['stored_length'],r['types']] for r in records)])+b'\n')
        need(edges==src['typed_s7']['emitted_physical_s7_fields'] and foreign==src['typed_s7']['typed_foreign_endpoint_occurrences'],'typed search lost rows')
        return dict(profile=profile,layout=layout,pack_pin=ep,actual_physical_street_queries=s.count['RD'],returned_physical_s7=edges,actual_s0_s2_endpoint_reads=2*edges,foreign_s2_endpoint_reads=foreign,query_logical_sha256=hs.hexdigest(),seconds=round(time.monotonic()-t,3),pack_bytes=(dst/'DATA.PACK').stat().st_size,native=False,full_mp0=False,road_permissions=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    a=sub.add_parser('verify')
    for n in ('base','work','joined_root','search_root','profile','layout'):a.add_argument(n)
    a=sub.add_parser('find')
    for n in ('base','pack','pin','city','street'):a.add_argument(n)
    a=p.parse_args()
    if a.cmd=='verify':print(json.dumps(run_profile(Path(a.base),Path(a.work),Path(a.joined_root),Path(a.search_root),a.profile,a.layout),indent=2));exit()
    v,_=modules(a.base)
    with v.baseline(a.base).Bundle(a.base,a.pack,a.pin) as b,TypedCrossResourceSession(a.base,v.Provider(b)) as s:print(enc(s.find(a.city,a.street)).decode())
