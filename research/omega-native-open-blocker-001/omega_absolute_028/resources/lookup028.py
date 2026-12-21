"""Cached, read-only bilingual author-city street lookup, never a vehicle destination.
Requires a separately pinned EDITION.json and field BUILD.json. Normalization is host-only;
the actual CT/CL/RT/RL trie is walked and S7/S5 panel keys are returned for highlighting.
"""
import argparse,collections,contextlib,json,sqlite3,struct,unicodedata
from pathlib import Path
from search028 import modules,hp,js,sh,need,ROLES,name,fence
def key(v):return unicodedata.normalize('NFC',v.strip()).casefold()
class StreetSearch:
    def __init__(self,repo,directory,expected,field):
        q=directory/'EDITION.json';need(hp(q)==expected,'different city edition')
        m=json.loads(q.read_bytes());need(m['schema']=='omega028/author-city/1' and m['native'] is False and m['s8']==0 and m['release']=='BLOCKER 001 / NO_GO','foreign search kind')
        self.domain=d=m['domain'];self.profile=d['profile'];self.layout=m['layout'];_,self.reader,_=modules(repo)
        need(hp(field/'BUILD.json')==d['fields_sha256'],'foreign physical generation')
        fm=json.loads((field/'BUILD.json').read_bytes());slotfile=field/'slots.sqlite'
        need(fm['geometry_sha256']==d['geometry_sha256'] and hp(slotfile)==fm['artifacts']['slots.sqlite']['sha256'] and fm['layout']==m['layout'],'different panel index')
        expected_names={name(k) for k in ROLES}|{'S7.fragment','S7-spans.json','unicode-source.private.json'}
        need(set(m['files'])==expected_names and all(not (directory/f).is_symlink() and hp(directory/f)==digest for f,digest in m['files'].items()),'changed file')
        bodies={}
        for k in ROLES:
            b=(directory/name(k)).read_bytes()
            if k!='RD':b=self.reader.unpack_physical(b)[0]
            _,bodies[k]=self.reader.envelope(b,k,fence(sh(js(d).encode()),self.layout,b'CITY SEARCH 028'))
        cid,s,at=struct.unpack('<I36sI',bodies['CL']);self.t=(self.reader.text_slot(s),); self.ct=self.reader.trie_read(bodies['CT'],self.t)
        a,b,n=struct.unpack_from('<3I',bodies['RT'],at);need(not cid and not at and not a,'unknown city root')
        rows=list(struct.iter_unpack('<I3s46s8s',bodies['RL']));need(b+1==len(rows),'bad street range')
        self.rd=tuple(i for i,p,s,z in rows);self.words=tuple(self.reader.text_slot(s) for i,p,s,z in rows)
        self.rt=self.reader.trie_read(bodies['RT'][at+12:at+12+14*n],self.words);self.lang=collections.defaultdict(set)
        self.display={}; word_by_id=dict(zip(self.rd,self.words,strict=True));self.by_id=word_by_id
        for e in json.loads((directory/'unicode-source.private.json').read_bytes()):
            i=e['author_rd'];s=e['source'];self.display[i]=s
            for raw in [s]+[row[1] for row in e['ways']]:self.lang[key(raw)].add(word_by_id[i])
        wire=(directory/'S7.fragment').read_bytes(); self.refs=collections.defaultdict(list)
        with contextlib.closing(sqlite3.connect(slotfile.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
            for p,off,n in json.loads((directory/'S7-spans.json').read_bytes()):
                panel=dict(db.execute('select slot,key from s5 where panel=?',(p,)))
                for slot,tag,rd in struct.iter_unpack('<HBI',wire[off:off+n*7]):
                    need(tag==0 and rd in word_by_id and slot in panel,'bad S7 reference')
                    self.refs[rd].append((p,slot,panel[slot]))
    def find(self,city,street):
        if key(city) not in (key(self.domain['name']),key(self.domain['name:en'])):return []
        if self.reader.lookup(self.ct,self.t,self.t[0],exact=True)!=(0,):raise ValueError('bad city')
        found=[]
        for word in sorted(self.lang.get(key(street),set())):
            for j in self.reader.lookup(self.rt,self.words,word,exact=True):
                i=self.rd[j];found.append({'author_domain':[self.domain['city_relation'],self.domain['municipality_relation']],'author_rd':i,'source':self.display[i],'wire':word.decode('ascii'),'physical_s5':sorted(self.refs[i]),'scope':'STREET_EXTENT_ONLY','route_target':False})
        return found
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','resource','fields'):p.add_argument('--'+n,required=True,type=Path)
    for n in ('sha256','city','street'):p.add_argument('--'+n,required=True)
    a=p.parse_args();print(js(StreetSearch(a.repo,a.resource,a.sha256,a.fields).find(a.city,a.street)))
