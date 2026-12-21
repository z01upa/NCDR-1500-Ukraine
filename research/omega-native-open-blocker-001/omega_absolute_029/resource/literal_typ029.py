"""One referenced companion dictionary, for verified literal-only LAB search editions.
Not an OEM TYP reconstruction. No donor service identity or inferred suffix is used.
"""
import argparse,hashlib,json,os,struct,sys
from pathlib import Path
from domains029 import deps,need,pin,js
def read(base,search,expected):
    s,reg=deps(base);wr,r,_=s.modules(base); manifest=next((search/f for f in ('SEARCH.json','EDITION.json') if (search/f).is_file()),None)
    need(manifest and pin(manifest)==expected,'wrong manifest');m=json.loads(manifest.read_bytes())
    prefix=(s.fence(m['mp0_sha256'],m['layout']) if manifest.name=='SEARCH.json' else s.fence(s.sh(js(m['domain']).encode()),m['layout'],b'CITY SEARCH 028'))
    need(m['native'] is False,'not an inert author edition')
    def val(slot):
        a,_,b=slot.partition(b'\0');need(a and a.isascii() and not any(b),'wrong bounded ASCII literal');return a
    body={}
    for role in ('RD','RL'):
        p=search/s.name(role);v=m['files'][p.name];h=v if isinstance(v,str) else v['sha256']
        need(pin(p)==h,'foreign physical search resource')
        data=p.read_bytes();raw=data if role=='RD' else r.unpack_physical(data)[0]
        ct,body[role]=r.envelope(raw,role,prefix)
        need(ct and len(body[role])==ct*(60 if role=='RD' else 61),'unexpected row stride')
    refs={};words=[]
    for n,pad,w,tail in struct.iter_unpack('<I3s46s8s',body['RL']):
        need(not any(pad+tail) and n not in refs,'bad RL binding');refs[n]=val(w)
    for row in struct.iter_unpack('<II4i36s',body['RD']):
        idx=len(words);stem=val(row[-1]);need(row[1]==0 and stem==refs.get(idx) and 0<len(stem)<=36,'not an explicit full literal with no nonzero type');words.append(stem)
    need(len(words)==len(refs),'dictionary coverage');return wr,r,prefix,words
def verify(base,source,source_pin,path):
    wr,r,prefix,words=read(base,source,source_pin);raw=r.unpack_physical(path.read_bytes())[0]
    need(raw[:84]==prefix and len(raw)==148 and struct.unpack_from('<HII',raw,84)==(1,1,148),'wrong TYP edition/count/extent')
    meta,suffix=struct.unpack_from('<13s41s',raw,94);need(not any(meta),'changed private LAB padding')
    value,_,end=suffix.partition(b'\0');need(not any(end),'dirty suffix padding')
    for w in words:need(((w+b' '+value if value else w)[:45])==w,'suffix changes a verified full literal')
    return {'manifest_sha256':source_pin,'typ_sha256':pin(path),'physical_bytes':path.stat().st_size,'logical_bytes':len(raw),'rd_rl_rows_verified':len(words),'referenced_suffixes':1,'empty_literal_only':True,'cross_resource_scope':'RD+RL exact full labels; no PDX/IOF/IL coverage','native':False}
def build(base,source,source_pin,path):
    need(path.name.endswith('.NON_DRIVABLE.zip1') and not path.exists(),'fresh LAB output required');wr,r,prefix,words=read(base,source,source_pin)
    sys.path.insert(0,str(base/'research/omega-native-open-blocker-001/omega_absolute_015/resources'));import corners_resource_015 as c
    need(pin(c.__file__)=='75a78f446c172d0b2100fab5c3f95381e3978b638ebaa97ac7103a3b93311277','unrecognised TYP writer')
    raw=c.logical(prefix,c.TYP,1,bytes(13)+c.fixed('',41));data=wr.wrap_zip1(raw)
    with path.open('xb') as f:f.write(data)
    return verify(base,source,source_pin,path)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('op',choices=('build','verify'));p.add_argument('base',type=Path);p.add_argument('source',type=Path);p.add_argument('source_pin');p.add_argument('output',type=Path);a=p.parse_args();print(js((build if a.op=='build' else verify)(a.base,a.source,a.source_pin,a.output)))
