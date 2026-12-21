"""Bounded typed OSM dependency recovery, never a routing permission. Requires osmium-tool.
Pins are verified before any working set is created. National data are never indexed.
Selected root relations must be in the extract. No recursion into relation members.
All produced geodata stay private: © OpenStreetMap contributors, ODbL 1.0.
"""
import argparse, collections, hashlib, json, os, re, subprocess, tempfile
from pathlib import Path
NATIONAL='e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881'
WINDOW='10637d1d2c66cf2f01afc09493dc42e4c4e44341fbaabc51d0d3045885291552'
def sha(p):
    with Path(p).open('rb') as s:return hashlib.file_digest(s,'sha256').hexdigest()
def fields(line):
    data=line.rstrip(b'\n').split(b' '); key=data[0]
    if not re.fullmatch(rb'[nwr][1-9][0-9]*', key):raise ValueError('bad identifier')
    return key,{item[:1]:item[1:] for item in data[1:]}
def refs(key,f):
    if key.startswith(b'n'):return []
    if key.startswith(b'w'):return [k for k in f[b'N'].split(b',') if k]
    return [member.split(b'@',1)[0] for member in f[b'M'].split(b',') if member]
def run(cmd, output):
    with open(output,'xb') as s:
        p=subprocess.run(cmd,stdout=s, check=False,env=dict(os.environ,OSMIUM_POOL_THREADS='2'))
    return p.returncode
def lookup(src, ids, osm, work, label):
    if not ids:return {}
    p=work/(label+'.ids'); p.write_bytes(b'\n'.join(sorted(ids))+b'\n')
    op=work/(label+'.opl')
    # Get exactly the requested IDs, never expand nested relation members.
    with op.open('xb') as s:
        proc=subprocess.run([osm,'getid','-i',str(p),'-f','opl',str(src)],stdout=s,stderr=subprocess.PIPE,env=dict(os.environ,OSMIUM_POOL_THREADS='2'))
    rows={}
    with op.open('rb') as s:
        for line in s:
            k,_=fields(line)
            if k not in ids or k in rows:raise ValueError('unexpected/duplicate lookup result')
            rows[k]=line
    if proc.returncode!=0 and not(proc.returncode==1 and len(rows)<len(ids) and not proc.stderr.strip()):
        raise ValueError('osmium lookup failure: '+repr(proc.stderr[-400:]))
    return rows
def build(national,region,out,osm='osmium',*,national_sha=NATIONAL,region_sha=WINDOW,max_roots=64,max_members=128,max_nodes=100000,admit='road'):
    national,region,out=map(Path,(national,region,out))
    if out.exists() or not out.name.endswith('.SOURCE_ONLY'):raise ValueError('new SOURCE_ONLY directory required')
    if sha(national)!=national_sha or sha(region)!=region_sha:raise ValueError('wrong source')
    if not(0<max_roots<=128 and 0<max_members<=512 and 0<max_nodes<=250000) or admit not in ('road','restriction'):raise ValueError('invalid policy')
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        t=Path(temp);rp=t/'r.opl'
        if run([osm,'cat','-t','relation','-f','opl',str(region)],rp):raise ValueError('regional read failed')
        candidates={}; dispositions=collections.Counter()
        with rp.open('rb') as s:
            for line in s:
                k,f=fields(line);tags=set(f[b'T'].split(b','))
                if (admit=='road' and not {b'type=route',b'route=road'}<=tags) or (admit=='restriction' and b'type=restriction' not in tags):continue
                children=refs(k,f)
                if not children or len(children)>max_members or any(x.startswith(b'r') for x in children):
                    dispositions['oversize_nested_or_empty']+=1;continue
                if k in candidates:raise ValueError('duplicate root')
                candidates[k]=(line,children)
        if not candidates:raise ValueError('no eligible root')
        ordered=sorted(candidates,key=lambda k:int(k[1:]))
        # Prefer bounded roots crossing the extract, determined by typed child presence.
        all_children={c for _,children in candidates.values() for c in children}
        if len(all_children)>300000:raise ValueError('preselection budget exceeded')
        local=lookup(region,all_children,osm,t,'regional-members')
        selected=sorted(ordered,key=lambda k:(not any(x not in local for x in candidates[k][1]),int(k[1:])) )[:max_roots]
        seeds={c for k in selected for c in candidates[k][1]}; rootset=set(selected)
        src=lookup(national,rootset|seeds,osm,t,'national-members')
        for k in rootset:
            if src.get(k)!=candidates[k][0]:raise ValueError('regional root does not reproduce nationally')
        for k in seeds & local.keys():
            if src.get(k)!=local[k]:raise ValueError('local/national member mismatch')
        nds={n for k in seeds if k in src and k[:1]==b'w' for n in refs(*fields(src[k]))}
        if len(nds)>max_nodes:raise ValueError('node budget exceeded, no partial publication')
        localnds=lookup(region,nds,osm,t,'regional-nodes')
        natnds=lookup(national,nds,osm,t,'national-nodes')
        if any(natnds.get(k)!=v for k,v in localnds.items()):raise ValueError('local/national node mismatch')
        absent=(seeds-src.keys())|(nds-natnds.keys())
        restored=(seeds-local.keys()-absent)|(nds-localnds.keys()-absent)
        whole={**src,**natnds}
        closed=[]
        for k in selected:
            children=candidates[k][1]
            if all(x in src and all(n in natnds for n in refs(*fields(src[x]))) for x in children):closed.append(k)
        staged=t/'publish'; staged.mkdir()
        def order(k):return (b'nwr'.index(k[:1]),int(k[1:]))
        for fname,keys in [('restored.opl',restored),('scoped-closure.opl',whole)]:
            with (staged/fname).open('xb') as s:
                for k in sorted(keys,key=order):s.write(whole[k])
        def bins(keys):return dict(sorted(collections.Counter(x[:1].decode() for x in keys).items()))
        receipt=dict(schema='typed-source-closure/1',national_sha256=national_sha,region_sha256=region_sha,
          scope=admit,max_roots=max_roots,max_members=max_members,max_nodes=max_nodes,
          eligible=len(candidates),skipped=dict(dispositions),selected=len(selected),closed=len(closed),
          cross_boundary_roots=sum(any(x not in local for x in candidates[k][1]) for k in selected),
          recovered_unique=bins(restored),absent_from_national=bins(absent),scoped_unique=bins(whole),
          direct_occurrences=sum(len(candidates[k][1]) for k in selected),node_occurrences=sum(len(refs(*fields(src[k]))) for k in seeds & src.keys() if k.startswith(b'w')),
          complete_geometry_for_scope=not bool(nds-natnds.keys()) and not any(x.startswith(b'w') for x in absent),
          source_only=True,native_permissions=0,complete_national_routing=False,mp0=False,
          output_sha256={p.name:sha(p) for p in sorted(staged.iterdir())})
        (staged/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
        if out.exists():raise FileExistsError(out)
        staged.rename(out)
        return receipt
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__)
    for k in ('national','region','out'):a.add_argument(k)
    a.add_argument('--osm',default='osmium')
    a.add_argument('--admit',choices=['road','restriction'],default='road')
    a.add_argument('--max-roots',type=int,default=64);a.add_argument('--max-members',type=int,default=128)
    a.add_argument('--max-nodes',type=int,default=100000)
    print(json.dumps(build(**vars(a.parse_args())),sort_keys=True))
