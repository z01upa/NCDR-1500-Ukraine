"""Read-only, aggregate ISO resource census; requires existing read-only codecs."""
import argparse, hashlib, json, os, struct
from collections import Counter
from pathlib import PurePosixPath
from optical_paths import read_image
from fea_records import records,cell
from pdx_inspect import inflate,inspect

TARGET={'FEA','PDX','MG1','MG2','MG3','PTI','PTP','VOICE'}
CAP=128*1024*1024

def role(path):
    p=PurePosixPath(path.split(';')[0].upper())
    if 'VOICE' in p.parts[:-1]:return 'VOICE'
    e=p.suffix.removeprefix('.')
    return e if e in TARGET else p.name if p.name in TARGET else None

def fea(data):
    levels=struct.unpack_from('>I',data,88)[0]
    if not 1<=levels<=4:raise ValueError('FEA level count outside codec')
    rows=[]
    for i in range(levels):
        nx,ny=struct.unpack_from('>II',data,124+76*i)
        if not 1<=nx*ny<=400000:raise ValueError('FEA grid outside audited limits')
        total=Counter()
        for j in range(nx*ny):
            buf,n,a,b=cell(data,i,j)
            total.update(cells=1,nonempty=int(bool(n)),records=sum(1 for _ in records(buf,n)),
                         compressed=int(b-a!=len(buf)))
        rows.append(dict(total))
    return rows

def probe(k,data,row):
    row['read']='HASH_MATCH'
    row['container_hint']='ZIP1_TAG' if data.startswith(b'ZIP1') else 'NO_LEADING_ZIP1_TAG'
    try:
        if k=='FEA':row['independent_levels']=fea(data)
        if k=='PDX':
            logical,meta=inflate(data); info=inspect(logical)
            row['independent_pdx']=dict(meta=meta,category_count=info['category_count'],
                primary_rows=info['primary']['rows'],secondary_rows=info['secondary']['rows'],
                primary_city_key_mismatches=info['primary']['key_mismatches'],
                secondary_grid_key_mismatches=info['secondary']['key_mismatches'],
                secondary_shared_rows=info['secondary']['matched_primary_rows'],
                secondary_unmatched_rows=info['secondary']['unmatched_primary_rows'],
                secondary_grid_dimensions_non_plus_one=info['secondary']['non_grid_plus_one_header_categories'])
    except (ValueError,struct.error,UnicodeError,KeyError) as ex:
        row['codec_exception']=type(ex).__name__

def directory(root):
    from pathlib import Path
    root=Path(root)
    results=[]
    for p in sorted(root.rglob('*')):
        if p.is_symlink():raise ValueError('symlink forbidden')
        name='/'+p.relative_to(root).as_posix()
        k=role(name)
        if k is None or not p.is_file():continue
        with p.open('rb') as src:
            n=os.fstat(src.fileno()).st_size
            if n>CAP:raise ValueError('resource over cap')
            data=src.read(CAP+1)
            if len(data)!=n:raise ValueError('resource changed')
        row=dict(path=name,role=k,bytes=n,sha256=hashlib.sha256(data).hexdigest())
        probe(k,data,row)
        row['read']='EXTRACTED_TREE_HASHED'
        results.append(row)
    return dict(scope='READ_ONLY_EXTRACTED_TREE_NO_NATIVE_REGISTRATION_CID_OR_AUDIO',
                release='NO_GO',counts=dict(Counter(r['role'] for r in results)),
                absent=sorted(TARGET-{r['role'] for r in results}),resources=results)

def audit(path):
    def sig(s):return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
    with open(path,'rb') as f:
        before=sig(os.fstat(f.fileno()))
        toc=read_image(path)
        results=[]
        for name,r in sorted(toc['nodes'].items()):
            k=role(name)
            if k is None or r['kind']!='file':continue
            n=r['size']
            row=dict(path=name, role=k,lba=r['lba'],bytes=n,sha256=r['sha256'])
            if n>CAP:row['read']='CAP_EXCEEDED'
            else:
                f.seek(r['lba']*2048);data=f.read(n)
                if len(data)!=n or hashlib.sha256(data).hexdigest()!=r['sha256']:
                    raise ValueError('ISO extent changed')
                probe(k,data,row)
            results.append(row)
        if sig(os.stat(path))!=before or sig(os.fstat(f.fileno()))!=before:raise ValueError('ISO changed')
    return dict(scope='READ_ONLY_ISO_INVENTORY_NO_NATIVE_REGISTRATION_CID_OR_AUDIO',release='NO_GO',
                counts=dict(Counter(x['role'] for x in results)),
                absent=sorted(TARGET-{x['role'] for x in results}),resources=results)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('iso')
    p.add_argument('--tree',action='store_true')
    args=p.parse_args()
    print(json.dumps((directory if args.tree else audit)(args.iso),indent=2))
