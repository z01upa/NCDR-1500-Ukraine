"""Read the O26 civic tries and current detached S7/S5/S0. Street highlights, never an address point."""
import argparse,collections,contextlib,hashlib,json,os,sqlite3,struct,sys
from pathlib import Path
from civic_s7_027 import imports,need,pin,ro,require_mp0,CP,js,sha,P
class Search:
    def __init__(self,repo,civic,civic_pin,mp0,mp0_pin,s7,s7_pin):
        self.repo=Path(repo);c,f=imports(repo);s7=Path(s7);mp0=Path(mp0)
        need(pin(s7/'S7-EDITION.json')==s7_pin,'wrong search binding')
        m=json.loads((s7/'S7-EDITION.json').read_bytes());pm=require_mp0(mp0,mp0_pin)
        lay=pm['layout'].lower()
        need(m.get('release')=='BLOCKER 001 / NO_GO' and m.get('real_s8')==0 and m.get('route_target') is False and m.get('oem_verified') is False,'unsupported readiness promotion')
        need(m['schema']=='omega027-search-s7/1' and m['layout']==lay and
             m['mp0_manifest_sha256']==mp0_pin and m['geometry_sha256']==pm['geometry_sha256'] and
             m['civic_manifest_sha256']==civic_pin==CP[lay],'foreign physical/civic edition')
        files={'S7.fields','S7.catalog.json'}
        need(set(m['artifacts'])==files and set(x.name for x in s7.iterdir())==files|{'S7-EDITION.json'},'bad search binding inventory')
        for n in files:
            p=s7/n;need(not p.is_symlink() and p.stat().st_size==m['artifacts'][n]['bytes'] and pin(p)==m['artifacts'][n]['sha256'],'changed search body')
        self.m=m;self.byroad=collections.defaultdict(list);self.bykey={}
        self.cat=c.Catalogue(repo,civic,civic_pin)
        try:
            s0=(mp0/'S0.body').read_bytes();s5=(mp0/'S5.body').read_bytes();raw=(s7/'S7.fields').read_bytes()
            rdset={rd for city,rd in self.cat.reverse}
            rec=f.support('reader')
            catalog=json.loads((s7/'S7.catalog.json').read_bytes());need(catalog['schema']=='omega027-sparse-s7/1','invalid sparse table')
            prev=-1;pos=0
            with contextlib.closing(ro(mp0/'slots.sqlite')) as d:
                for panel,offset,count in catalog['panels']:
                    need(type(panel)==int and prev<panel and offset==pos and type(count)==int and count>0 and pos+7*count<=len(raw),'panel directory')
                    prev=panel;pos+=7*count
                    o0,n0,o5,n5=d.execute('select s0off,s0size,s5off,s5size from panels where panel=?',(panel,)).fetchone()
                    keys={i:k for i,k in d.execute('select slot,key from s5 where panel=?',(panel,))}
                    n=d.execute('select count(*) from s0 where panel=?',(panel,)).fetchone()[0]
                    pts,_=rec.s0(s0[o0:o0+n0],n)
                    ii=-1
                    for i,mode,rd in struct.iter_unpack('<HBI',raw[offset:pos]):
                        need(ii<i and i in keys and 8*(i+1)<=n5 and mode==0 and rd in rdset,'bad physical S7')
                        ii=i;k=keys[i];a,b,L=struct.unpack_from('<HHI',s5,o5+8*i)
                        xy=(pts[a],pts[b]);need(k not in self.bykey and xy[0]!=xy[1],'ambiguous physical source')
                        row={'panel':panel,'slot':i,'key':k,'rd':rd,'xy_e5':xy}
                        self.byroad[rd].append(row);self.bykey[k]=row
            logical=sorted((k,r['rd']) for k,r in self.bykey.items())
            need(pos==len(raw) and len(logical)==m['emitted_s7'] and sha((js(logical)+'\n').encode())==m['logical_sha256'],'incomplete/misbound S7 run')
        except BaseException:self.cat.close();raise
    def close(self):self.cat.close()
    def road(self,city,street,house=None):
        claims=self.cat.search(city,street,house)
        ids=sorted({r['historic_rd'] for r in claims})
        physical=sorted((r for rd in ids for r in self.byroad[rd]),key=lambda r:r['key'])
        return {'claims':len(claims),'historic_rd':ids,'source_keys':[r['key'] for r in physical],'physical':physical,
                'claim_scope':'HISTORICAL_H26_SOURCE_ONLY','physical_geometry_sha256':self.m['geometry_sha256'],'vehicle':False,'s8':False,'route_target':False,'match_extent':'STREET_ONLY_NOT_HOUSE_POSITION'}
    def match_cells(self,cells_dir):
        d=Path(cells_dir);m=json.loads((d/'manifest.json').read_bytes());need(m['geometry_sha256']==self.m['geometry_sha256'],'different graphics geometry')
        for name in ('bindings.jsonl','TYPE20.NON_DRIVABLE.labparts','holds.jsonl'):need(pin(d/name)==m['files'][name],'bad graphics member')
        sys.path.insert(0,str(self.repo/P/'omega_absolute_026/navigation'))
        from read_strokes import cells,content
        hit=set();allcells=set();absent=set();count=0
        for (c,i,shape),(pc,pi,k) in zip(cells(d/'TYPE20.NON_DRIVABLE.labparts',m),content(d/'bindings.jsonl'),strict=True):
            need((c,i)==(pc,pi),'graphics ordinal mismatch')
            if k not in self.bykey:continue
            v=self.bykey[k];xy=v['xy_e5']
            need((*xy[0],*xy[1])==shape and k not in hit,'S7 to actual graphics geometry mismatch')
            hit.add(k);allcells.add(c);count+=1
        held={k for k,why in content(d/'holds.jsonl')}
        absent=set(self.bykey)-hit;need(not (absent-held),'graphics source occurrence unaccounted')
        return {'geometry_sha256':m['geometry_sha256'],'tagged_strokes_checked':count,'distinct_cells':len(allcells),'graphics_holds':len(absent),'native_atlas':False,'graphic_manifest_sha256':pin(d/'manifest.json')}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('repo','civic','civic_pin','mp0','mp0_pin','s7','s7_pin','city','street'):p.add_argument(name)
    p.add_argument('--house');p.add_argument('--graphics')
    a=p.parse_args()
    with contextlib.closing(Search(a.repo,a.civic,a.civic_pin,a.mp0,a.mp0_pin,a.s7,a.s7_pin)) as s:
        print(js(s.road(a.city,a.street,a.house)))
        if a.graphics:print(js(s.match_cells(a.graphics)))
