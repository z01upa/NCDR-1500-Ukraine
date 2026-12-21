"""Source-attested road search using detached ordinary RT-node and RL-label layouts.

Only defined source name fields enter this lexical projection. Never a complete
RT/RL resource, a road/address permission, or evidence of Siemens execution.
"""
import argparse
import bisect
import collections
from contextlib import closing
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import sys
import tempfile

SCHEMA = 'omega026-detached-road-search/1'
DISPOSITION = 'LAB_NON_DRIVABLE_NOT_RT_RL'
ALIAS_FIELDS = ('name', 'name:uk', 'name:uk-Latn', 'name:en')  # explicit input contract, not language discovery
WORD = re.compile(r'[A-Za-z0-9]+(?: [A-Za-z0-9]+)*\Z', re.ASCII)
TREE = Path('research/omega-native-open-blocker-001')
NODES = 'RT-NODES.fragment'
SLOTS = 'RL-LABELS.fragment'
REFS = 'sources.sqlite'
RECEIPT = 'RESOURCE-TERMS.json'
FILES = {NODES,SLOTS,REFS}
PIN = {'author_search_018':'8879c67b02f6e50e25a99032618e9fca3254950f4a91decbd1c1079e638425da',
       'search_read_018':'7afe99247006327781f5fc8e82850c2a01f45797eaa0700b47debcaee8a7ddba'}

def required(ok,msg):
    if not ok: raise ValueError(msg)

def hfile(path):
    with Path(path).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def js(v):
    return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False)

def root():
    if os.getenv('OMEGA026_BASE'): return Path(os.environ['OMEGA026_BASE'])
    for p in Path(__file__).resolve().parents:
        if (p/TREE/'omega_absolute_025').is_dir(): return p
    raise ValueError('set OMEGA026_BASE to O25/O26 checkout')

def helpers():
    p=(root()/TREE/'omega_absolute_018/resources').resolve(strict=True)
    for name,sha in PIN.items(): required(hfile(p/(name+'.py'))==sha,'historic search helper changed')
    sys.path.insert(0,str(p))
    try: w=importlib.import_module('author_search_018'); r=importlib.import_module('search_read_018')
    finally: sys.path.pop(0)
    for mod in (w,r): required(Path(mod.__file__).resolve()==p/(mod.__name__+'.py'),'wrong imported helper')
    return w,r

def ro(path):
    path=Path(path).resolve(strict=True)
    required(not any(os.path.lexists(str(path)+s) for s in ('-journal','-wal','-shm')), 'unsealed SQLite; checkpoint to an independent snapshot first')
    return sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)

def project(v):
    if type(v) is not str or not v: return '', 'EMPTY'
    if not v.isascii(): return '', 'NON_ASCII_HELD'
    if not WORD.fullmatch(v): return '', 'OUTSIDE_SEARCH_ALPHABET'
    if len(v)>45: return '', 'OUTSIDE_SEARCH_WIDTH'
    return v.upper(), ('ASCII_EXACT' if v.upper()==v else 'ASCII_CASE_NORMALIZED')

def pinned_input(geo,sha):
    actual=hfile(geo)
    if sha is None:
        d=root()/TREE/'omega_absolute_025/geometry'
        required(hfile(d/'REGIONAL-BUILD-RECEIPTS.json')=='ec5405e813791328a55c2169d229403a1a41aaefd71a67621be770701c888236' and
                 hfile(d/'H26-TWIN-BUILDS.json')=='3884bd88deaaa27c99d7191130386ea4083fa5a0844e0f3b141fd6109fe3f58d', 'O25 input receipt pin mismatch')
        receipt=json.loads((d/'REGIONAL-BUILD-RECEIPTS.json').read_text())
        candidates={row['sqlite_sha256'] for profile in receipt.values() for row in profile['runs']}
        hr=json.loads((d/'H26-TWIN-BUILDS.json').read_text())
        candidates.update(row['sqlite_sha256'] for row in hr['h26']['runs'])
        required(actual in candidates,'input is not pinned in O25; provide explicit --geometry-sha for an independently supplied lab input')
    else:
        required(re.fullmatch(r'[0-9a-f]{64}',sha or '') and sha==actual,'explicit geometry SHA mismatch')
    return actual

def records(db):
    for way,display,raw in db.execute('select id,name,tags from ways order by id'):
        tags=json.loads(raw)
        required(type(tags) is dict and isinstance(way,int) and way>0 and type(display) is str,
                 'invalid source way')
        for field in ALIAS_FIELDS:
            if field in tags:
                original=tags[field]
                required(type(original) is str,'non-text source alias')
                key,status=project(original)
                yield way,field,original,key,status

def meta(db):
    m=dict(db.execute('select k,v from meta'))
    required(m.get('schema')=='omega025-neutral/v1' and m.get('disposition')=='LAB_NON_DRIVABLE_NOT_MP0','wrong geometry type')
    for k in ('source_sha256','source_index_sha256','geometry_sha256'):
        required(re.fullmatch(r'[0-9a-f]{64}',m.get(k,'')),'bad geometry provenance')
    return {k:m[k] for k in ('profile','layout','source_sha256','source_index_sha256','geometry_sha256')}

def expected_counts(ref):
    counts=dict(ref.execute('select state,count(*) from aliases group by state'))
    return {'states':counts,'source_claims':sum(counts.values()),'source_ways_with_claims':ref.execute('select count(distinct way_id) from aliases').fetchone()[0],
            'searchable_source_ways':ref.execute("select count(distinct way_id) from aliases where term<>''").fetchone()[0],
            'distinct_search_keys':ref.execute("select count(distinct term) from aliases where term<>''").fetchone()[0]}

def labels(ref):
    return tuple(r[0].encode('ascii') for r in ref.execute("select distinct term from aliases where term<>'' order by term"))

def build(geo,out,geometry_sha=None):
    geo=Path(geo); out=Path(out)
    required(not os.path.lexists(out) and out.suffix.lower() not in {'.iso','.img','.mp0','.bin'},'new lab directory only')
    digest=pinned_input(geo,geometry_sha)
    w,r=helpers()
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        tmp=Path(td)/'receipt';tmp.mkdir()
        with closing(ro(geo)) as src, closing(sqlite3.connect(tmp/REFS)) as ref:
            src.execute('begin'); scope=meta(src)
            ref.execute('create table aliases(way_id integer not null, field text not null, original text not null, term text not null, state text not null, primary key(way_id,field)) without rowid')
            ref.executemany('insert into aliases values(?,?,?,?,?)', records(src))
            ref.execute("create index aliases_term on aliases(term,way_id,field) where term<>''")
            ref.commit(); words=labels(ref);counts=expected_counts(ref)
        if words:
            body,n=w.subtree(words)
            required(n==len(r.trie_read(body,words)), 'historical reader disagrees with writer')
        else: body=b'';n=0  # empty lexical cohort emits zero bytes, never a fake root
        (tmp/NODES).write_bytes(body)
        (tmp/SLOTS).write_bytes(b''.join(t.ljust(46,b'\0') for t in words))
        m={'schema':SCHEMA,'scope':scope,'geometry_file_sha256':digest,**counts,'nodes':n,'sha256':{p:hfile(tmp/p) for p in sorted(FILES)},
           'fields':list(ALIAS_FIELDS),'disposition':DISPOSITION,'full_wire_roles':[],'real_s8':0,'release':'BLOCKER 001 / NO_GO',
           'attribution':'© OpenStreetMap contributors; https://www.openstreetmap.org/copyright; ODbL 1.0'}
        (tmp/RECEIPT).write_text(js(m)+'\n',encoding='utf8')
        verify(geo,tmp,geometry_sha=digest)
        # Never replace an existing directory, even in a parallel build.
        import ctypes
        lib=ctypes.CDLL(None,use_errno=True)
        if not hasattr(lib,'renameat2'): raise RuntimeError('exclusive directory publication not qualified on this host')
        if lib.renameat2(-100,os.fsencode(tmp),-100,os.fsencode(out),1):
            e=ctypes.get_errno(); raise OSError(e,os.strerror(e),out)
    return m

def open_wire(out):
    out=Path(out)
    required(not out.is_symlink() and {p.name for p in out.iterdir()}==FILES|{RECEIPT}
             and all(p.is_file() and not p.is_symlink() for p in out.iterdir()),'unexpected product inventory')
    m=json.loads((out/RECEIPT).read_text())
    required(m.get('schema')==SCHEMA and m.get('disposition')==DISPOSITION and m.get('full_wire_roles')==[]
             and m.get('real_s8')==0 and m.get('release')=='BLOCKER 001 / NO_GO' and m.get('fields')==list(ALIAS_FIELDS)
             and m.get('sha256')=={p:hfile(out/p) for p in sorted(FILES)},'scope or product SHA mismatch')
    _,r=helpers()
    raw=(out/SLOTS).read_bytes(); required(len(raw)%46==0,'incomplete 46-byte name slot')
    words=tuple(r.text_slot(row[0]) for row in struct.iter_unpack('46s',raw))
    required(words==tuple(sorted(set(words))) and all(len(s)<=45 and WORD.fullmatch(s.decode('ascii')) for s in words),'invalid label order')
    body=(out/NODES).read_bytes()
    if words:nodes=r.trie_read(body,words)
    else:
        required(body==b'','unexpected sentinel for empty domain')
        nodes=()
    required(len(words)==m['distinct_search_keys'] and len(nodes)==m['nodes'],'trie/slot count mismatch')
    return m,words,nodes,r

def verify(geo,out,geometry_sha=None):
    digest=pinned_input(geo,geometry_sha);m,words,nodes,r=open_wire(out)
    required(m['geometry_file_sha256']==digest,'wire projected from another geometry')
    with closing(ro(geo)) as src, closing(ro(Path(out)/REFS)) as ref:
        src.execute('begin');ref.execute('begin')
        required(meta(src)==m['scope'] and ref.execute('pragma integrity_check').fetchone()==('ok',),'input identity or database integrity')
        it=iter(ref.execute('select way_id,field,original,term,state from aliases order by way_id,case field when \'name\' then 0 when \'name:uk\' then 1 when \'name:uk-Latn\' then 2 else 3 end'))
        for claim in records(src): required(next(it,None)==claim,'source name omitted, changed or reordered')
        required(next(it,None) is None,'unwitnessed source name')
        required(labels(ref)==words and all(m.get(k)==v for k,v in expected_counts(ref).items()),'posting or lexical count mismatch')
    prefixes={s[:n] for s in words for n in range(1,len(s)+1)}
    for s in words: required(r.lookup(nodes,words,s,exact=True)==(bisect.bisect_left(words,s),),'exact lexical lookup mismatch')
    for s in prefixes:
        a=bisect.bisect_left(words,s); b=bisect.bisect_left(words,s+b'\xff')
        required(r.lookup(nodes,words,s,exact=False)==tuple(range(a,b)),'prefix lexical lookup mismatch')
    required(hfile(geo)==digest,'geometry changed during read')
    return {**m,'verified_exact':len(words),'verified_prefixes':len(prefixes)}

def lookup_way(out,way):
    m,_,_,_=open_wire(out)
    with closing(ro(Path(out)/REFS)) as db:
        aliases=[dict(field=f,original=v,key=k or None,state=s) for f,v,k,s in db.execute('select field,original,term,state from aliases where way_id=? order by field',(way,))]
    return {'way_id':way,'aliases':aliases,'source_scope':m['scope'],'route_target':False,'whole_wire_resource':False}

def query(out,term,exact=False,limit=100):
    required(type(limit) is int and 1<=limit<=1000,'limit outside 1..1000')
    termkey,status=project(term)
    required(termkey!='','query outside admitted ASCII spelling')
    m,words,nodes,r=open_wire(out)
    hit=r.lookup(nodes,words,termkey.encode(),exact=exact) if words else ()
    result=[];count=0
    with closing(ro(Path(out)/REFS)) as db:
        for i in hit:
            key=words[i].decode('ascii')
            for row in db.execute("select way_id,field,original from aliases where term=? and term<>'' order by way_id,field",(key,)):
                count+=1
                if len(result)<limit:result.append({'way_id':row[0],'field':row[1],'original':row[2],'key':key,'lexical_slot':i})
    return {'source_scope':m['scope'],'matches':count,'truncated':len(result)<count,'results':result,'route_target':False,'whole_wire_resource':False}

def main():
    p=argparse.ArgumentParser(description=__doc__);sp=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('build','verify'):
        a=sp.add_parser(cmd);a.add_argument('geo');a.add_argument('out');a.add_argument('--geometry-sha')
    a=sp.add_parser('query');a.add_argument('out');a.add_argument('term');a.add_argument('--exact',action='store_true');a.add_argument('--limit',type=int,default=100)
    a=sp.add_parser('lookup-way');a.add_argument('out');a.add_argument('way',type=int)
    kw=vars(p.parse_args());cmd=kw.pop('cmd');print(js(globals()[cmd.replace('-','_')](**kw)))
if __name__=='__main__': main()
