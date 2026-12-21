"""Pack physically indexed dated O29 city roles with detached S0/S5/S7. Never manufactures an MP0.
EDITION.json SHA is an externally supplied pin. After staging, lookup needs only the physical pack;
it does not query an OSM/coordinate database or read a FEA/neutral sidecar.
"""
import argparse, hashlib, json, sqlite3, struct, tempfile
from collections import defaultdict
from contextlib import closing
from pathlib import Path
from cross_resource_session_029 import CrossResourceSession,D,KINDS,at,h,modules,need
NAT='e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881'
def enc(d):return json.dumps(d,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def hp(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def admit(base,search,field,pin,out,typ=None,typ_pin=None):
    v,_=modules(base);search,field,out=map(Path,(search,field,out))
    need(hp(search/'EDITION.json')==pin,'different search generation')
    m=json.loads((search/'EDITION.json').read_bytes());d=m['domain'];pf=d['profile'];layout=m['layout'];gp=d['geometry_sha256'];members={}
    need(m['schema']=='omega029/multi-owner-street/1' and m['native'] is False and m['s8']==0 and m['release']=='BLOCKER 001 / NO_GO' and d['national_source_sha256']==NAT and layout in ('a','b'),'unsupported dated domain')
    g=json.loads((Path(base)/D/'omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json').read_bytes())
    need(g[pf]['runs'][0]['sqlite_sha256']==gp and hp(field/'BUILD.json')==d['fields_sha256'],'unbound dated physical fields')
    f=json.loads((field/'BUILD.json').read_bytes());need((f['profile'],f['layout'],f['geometry_sha256'],f['source_sha256'],f['mp0_emitted'],f['native_permissions'],f['drivable'])==(pf,layout,gp,d['regional_source_sha256'],False,0,False),'mixed field editions')
    names={k:k+'.NON_DRIVABLE.'+('raw' if k=='RD' else 'zip1') for k in KINDS};names.update({'S7':'S7.fragment','S7.SPANS':'S7-spans.json'})
    need(set(m['files'])==set(names.values())|{'unicode-source.private.json'},'incomplete or unknown declared search resource')
    for k,n in names.items():
        p=search/n;members[k]=(p,p.stat().st_size,m['files'][n])
    need(hp(search/'unicode-source.private.json')==m['files']['unicode-source.private.json'],'inconsistent source ledger')
    for k in ('S0','S5'):
        n=k+'.body';p=field/n;r=f['artifacts'][n];members[k]=(p,r['bytes'],r['sha256'])
    if typ is not None:
        typ=Path(typ);need(typ_pin is not None and hp(typ)==typ_pin,"TYP external pin differs")
        members["TYP"]=(typ,typ.stat().st_size,typ_pin)
    slots=field/'slots.sqlite';need(hp(slots)==f['artifacts'][slots.name]['sha256'],'slot directory differs')
    with closing(sqlite3.connect(slots.resolve().as_uri()+'?immutable=1&mode=ro',uri=True)) as db:
        # Nothing here reads XY, typed endpoints, names, segment keys or policy.
        panels=[list(x) for x in db.execute('select p.panel,p.s0off,p.s0size,p.s5off,p.s5size,(select count(*) from s0 s where s.panel=p.panel) from panels p order by p.panel')]
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        dr=Path(td)/'dirs';dr.write_bytes(enc({'domain_stamp':h(enc(d)),'geometry':gp,'panels':panels}));members['PANELS.029']=(dr,dr.stat().st_size,hp(dr))
        return v.baseline(base).pack(base,out,pf,gp,layout,members)
class DatedCrossResourceSession(CrossResourceSession):
    def __init__(self,base,provider):
        super().__init__(base,provider)
        try:
            need(self.mp is None and self.prefix[16:32].rstrip(b'\0')==b'CITY SEARCH 028','not a standalone city search')
            def meta(k):
                cap=provider.bundle.bind(k);need(cap.size<=16<<20,'oversize bounded directory')
                with provider.open_member(k) as f:return json.load(f)
            d=meta('PANELS.029');need(self.prefix[32:48].rstrip(b'\0')==('G'+d['domain_stamp'][:13]).encode() and d['geometry']==provider.bundle.geometry_sha256,'dated edition fence differs')
            self.panels={};last=-1
            for p,off0,len0,off5,len5,n0 in d['panels']:
                need(p>last and n0>=0 and len0>=0 and len5>=0 and len5%8==0 and (not n0)==(not len0),'invalid panel directory');last=p;self.panels[p]=(off0,len0,off5,len5,n0)
            for k,i in [('S0',0),('S5',2)]:
                cursor=0
                for off,n in sorted((r[i],r[i+1]) for r in self.panels.values() if r[i+1]):
                    need(off==cursor,'incomplete/overlapping '+k+' ownership');cursor+=n
                need(cursor==provider.bundle.bind(k).size,'extra '+k+' physical data')
            self.spans={};end=0;prev=-1
            for p,off,num in meta('S7.SPANS'):
                need(p>prev and p in self.panels and off==end and num>0,'invalid S7 span');self.spans[p]=(off,num);end+=7*num;prev=p
            need(end==provider.bundle.bind('S7').size,'incomplete S7 spans')
            self.parts={k:self.stack.enter_context(provider.open_member(k)) for k in ('S0','S5','S7')};self.rdpages=None
        except BaseException:self.close();raise
    def s7rows(self,p):
        start,n=self.spans[p];raw=at(self.parts['S7'],start,7*n);prev=-1
        for i,(slot,t,rd) in enumerate(struct.iter_unpack('<HBI',raw)):
            need(prev<slot<self.panels[p][3]//8 and t==0 and rd<self.count['RD'],'invalid detached S7 owner');prev=slot
            yield i,slot,rd
    def find(self,city,street):
        ans=super().find(city,street)
        if ans['match'] is None:return ans
        if self.rdpages is None:
            ids=defaultdict(list)
            for p in self.spans:
                for r in {r for _,_,r in self.s7rows(p)}:ids[r].append(p)
            need(len(ids)==self.count['RD'],'unrepresented RD in detached search');self.rdpages=ids
        rd=ans['match']['rd'];edges=[]
        for p in self.rdpages[rd]:
            off,n,off5,n5,n0=self.panels[p];xy=self.read.coords(at(self.parts['S0'],off,n),n0,True)
            # S5 is the confirmed 8-byte detached suffix, never treated as the 14-byte historical record.
            for row,slot,r in self.s7rows(p):
                if r!=rd:continue
                a,b,m=struct.unpack('<HHI',at(self.parts['S5'],off5+8*slot,8))
                need(a!=b and a<n0 and b<n0 and m>0,'bad S5 detached endpoints/length')
                edges.append({'panel':p,'s7':row,'s5':slot,'slots':[a,b],'ends':[xy[a],xy[b]],'stored_length':m})
        xx,yy=zip(*(pt for e in edges for pt in e['ends']))
        need(ans['match']['rd_bbox']==[min(xx),min(yy),max(xx)-min(xx),max(yy)-min(yy)],'dated RD/S7/S5/S0 envelope differs')
        ans.update(graph_status='DETACHED_S7_S5_S0_ONLY',full_mp0=False,fea_status='NO_GRAPHICS_JOIN',edges=edges)
        return ans
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='op',required=True)
    a=sub.add_parser('stage')
    for n in ('base','search','fields','search_manifest_sha256','dest'):a.add_argument(n)
    a=sub.add_parser('lookup')
    for n in ('base','bundle','edition_pin','city','street'):a.add_argument(n)
    a=p.parse_args()
    if a.op=='stage':print(admit(a.base,a.search,a.fields,a.search_manifest_sha256,a.dest));return
    v,_=modules(a.base)
    with v.baseline(a.base).Bundle(a.base,a.bundle,a.edition_pin) as b,DatedCrossResourceSession(a.base,v.Provider(b)) as s:print(enc(s.find(a.city,a.street)).decode())
if __name__=='__main__':main()
