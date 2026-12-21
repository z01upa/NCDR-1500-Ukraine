"""Read fresh edition-pinned CT->CL->RT->RL->RD, detached S7, S5/S0 and inert text.
Checks city-scoped physical ranges and exact Unicode-to-wire source aliases. No geometry fallback.
"""
import argparse,collections,contextlib,hashlib,json,struct,unicodedata
from pathlib import Path
from domains029 import deps,need,pin,js
def key(x):return unicodedata.normalize('NFC',x).casefold().strip()
class Index:
    def __init__(self,base,out,manifestpin,field):
        s,reg=deps(base);m_path=out/'EDITION.json';need(pin(m_path)==manifestpin,'different expected search edition')
        m=json.loads(m_path.read_bytes());d=m['domain'];w,r,h=s.modules(base);self.r=r
        need(m['schema']=='omega029/multi-owner-street/1' and m['native'] is False and m['s8']==0 and m['release']=='BLOCKER 001 / NO_GO','invalid scope')
        need(pin(field/'BUILD.json')==d['fields_sha256'],'different field edition')
        fm=json.loads((field/'BUILD.json').read_bytes());need(fm['layout']==m['layout'] and fm['geometry_sha256']==d['geometry_sha256'],'mixed fields')
        for name in ('slots.sqlite','S5.body','S0.body'):need(pin(field/name)==fm['artifacts'][name]['sha256'],'corrupt physical input')
        files={s.name(role) for role in s.ROLES}|{'S7.fragment','S7-spans.json','unicode-source.private.json'}
        need(set(m['files'])==files and all(not (out/n).is_symlink() and pin(out/n)==m['files'][n] for n in files),'missing or different resource')
        bodies={};counts={};fence=s.fence(s.sh(js(d).encode()),m['layout'],b'CITY SEARCH 028')
        for role in s.ROLES:
            raw=(out/s.name(role)).read_bytes()
            if role!='RD':raw=r.unpack_physical(raw)[0]
            counts[role],bodies[role]=r.envelope(raw,role,fence)
        self.ids={};self.labels={};self.alias=collections.defaultdict(set);self.owners=d['owners'];self.cty={}
        def val(x):return r.text_slot(x)
        for i,row in enumerate(struct.iter_unpack('<I30s76s68s',bodies['CTY'])):
            c,p,v,t=row;entry=d['owners'][c];need(c==i and not any(p+t) and val(v).decode()==entry['name:en'].upper(),'wrong CTY owner label')
            self.cty[c]=val(v)
            for word in [entry['name'],entry['name:en']]:
                need(key(word) not in self.ids or self.ids[key(word)]==c,'conflicting city aliases');self.ids[key(word)]=c
        cl=list(struct.iter_unpack('<I36sI',bodies['CL']));terms=tuple(val(x) for _,x,_ in cl);self.ct=r.trie_read(bodies['CT'],terms);self.ctwords=terms
        rl=list(struct.iter_unpack('<I3s46s8s',bodies['RL']));rd=list(struct.iter_unpack('<II4i36s',bodies['RD']));rt=bodies['RT'];seen=set();sp=[];sr=[];self.roads={};self.roots={}
        need(len(self.cty)==counts['CTY']==len(self.owners)==counts['CL']==len(cl) and len(rl)==counts['RL']==len(rd)==counts['RD'] and not counts['RT'] and len(self.ct)==counts['CT'],'different role counts')
        for j,(c,w,at) in enumerate(cl):
            need(c in self.cty and terms[j]==self.cty[c] and r.lookup(self.ct,terms,terms[j],exact=True)==(j,),'CT city lookup')
            lo,hi,n=struct.unpack_from('<3I',rt,at);end=at+12+14*n;need(lo<=hi<len(rl) and end<=len(rt),'bad RT extent')
            rr=rl[lo:hi+1];words=tuple(val(v) for _,p,v,t in rr);need(words==tuple(sorted(set(words))),'duplicate street within owner')
            tree=r.trie_read(rt[at+12:end],words);need(len(tree)==n,'bad RT node count');self.roots[c]=(tree,words,tuple(i for i,_,_,_ in rr));sp.append((at,end));sr.append((lo,hi+1))
            for j,(i,p,v,t) in enumerate(rr):
                need(0<=i<len(rd) and not any(p+t) and rd[i][:2]==(c,0) and val(rd[i][-1])==words[j] and i not in seen and r.lookup(tree,words,words[j],exact=True)==(j,),'street binding');seen.add(i);self.roads[i]=(c,words[j].decode())
        for spans,end in [(sp,len(rt)),(sr,len(rl))]:
            last=0
            for i,j in sorted(spans):need(i==last and i<j,'gapped or overlapping scope');last=j
            need(last==end,'unowned trailing field')
        need(len(seen)==len(rd),'orphaned RD')
        ev=json.loads((out/'unicode-source.private.json').read_bytes());self.refs=collections.defaultdict(list)
        for x in ev:
            i=x['author_rd'];c,w=self.roads[i];need(x['city_id']==c and all(w==en.upper() for wid,en in x['ways']) and x['ways'] and i not in self.labels,'name ownership')
            self.labels[i]=x['source']
            for word in [x['source']]+[z[1] for z in x['ways']]:self.alias[(c,key(word))].add(w)
        need(len(self.labels)==len(rd),'missing source label')
        spans=json.loads((out/'S7-spans.json').read_bytes());last=0;logical=[];extent={};ids=set();pre=-1
        with contextlib.closing(reg.rb(field/'slots.sqlite')) as db,(field/'S0.body').open('rb') as s0,(field/'S5.body').open('rb') as s5,(out/'S7.fragment').open('rb') as s7:
            for panel,at,n in spans:
                need(at==last and n>0 and panel>pre,'bad S7 directory');pre=panel;last+=7*n
                pos,size,p0,z0=db.execute('select s5off,s5size,s0off,s0size from panels where panel=?',(panel,)).fetchone()
                v={i:(x,a,b) for i,x,a,b in db.execute('select slot,node,x,y from s0 where panel=?',(panel,))}
                s0.seek(p0);source_xy=h.xy_section(s0.read(z0),len(v),False);need(all(v[i][1:]==xy for i,xy in enumerate(source_xy)),'detached physical S0 does not match point index')
                g={i:(k,a,b) for i,k,a,b in db.execute('select slot,key,a,b from s5 where panel=?',(panel,))};s5.seek(pos);raw=s5.read(size)
                part=s7.read(7*n);need(len(part)==7*n,'S7 truncated')
                for slot,tag,i in struct.iter_unpack('<HBI',part):
                    need(slot in g and i in self.roads and tag==0 and (panel,slot) not in ids,'foreign physical S7');ids.add((panel,slot))
                    k,a,b=g[slot];u,V,metric=struct.unpack_from('<HHI',raw,8*slot);aa,x,y=v[u];bb,X,Y=v[V];need(metric>0 and (a,b)==(aa,bb),'typed S5 mismatch')
                    box=(min(x,X),min(y,Y),max(x,X),max(y,Y));prev=extent.get(i,box);extent[i]=tuple(f(x,y) for f,x,y in zip((min,min,max,max),box,prev));self.refs[i].append((panel,slot,k));logical.append((k,*self.roads[i]))
            need(not s7.read(1),'extra S7 data')
        need(set(extent)==set(self.roads),'incomplete RD ownership')
        for i,(a,b,c,d_) in extent.items():need(rd[i][2:6]==(a,b,c-a,d_-b),'wrong physical RD bbox')
        self.report={'profile':d['profile'],'layout':m['layout'],'manifest_sha256':manifestpin,'rd':len(rd),'s7':len(ids),'city_domains':len(self.owners),'logical_bindings_sha256':s.sh(js(sorted(logical)).encode()),'native':False,'s8':0}
    def find(self,city,street):
        c=self.ids.get(key(city))
        if c is None:return []
        tree,words,ids=self.roots[c];r=self.r;out=[]
        for word in sorted(self.alias.get((c,key(street)),())):
            for j in r.lookup(tree,words,word.encode('ascii'),exact=True):
                i=ids[j];out.append({'owner':self.owners[c]['city_key'],'rd':i,'source_name':self.labels[i],'wire_name':word,'S5':self.refs[i],'route_target':False})
        return out
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('resource',type=Path);p.add_argument('sha256');p.add_argument('fields',type=Path);p.add_argument('--find',nargs=2);a=p.parse_args();i=Index(a.base,a.resource,a.sha256,a.fields)
    print(js(i.find(*a.find) if a.find else i.report))
