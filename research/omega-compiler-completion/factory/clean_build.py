"""Offline synthetic-only compiler check. No OEM files or validator changes.
Use only trusted sources: -I -S is dependency isolation, not a security sandbox.
python3 -I -S -B factory/clean_build.py fea NEW_OUTPUT --entry extended.py
The new directory contains synthetic.fea and a SHA256SUMS receipt for that
file. Source digests, checks and version information go to stdout as JSON.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import zlib

WRITERS=('cell_storage.py','composition.py','fea_records.py','level_frame.py')
READER='inner_audit.py'
BUILD="""
from pathlib import Path
import sys, importlib, json
sys.path.insert(0,str(Path.cwd()))
mod=importlib.import_module(sys.argv[1])
data=mod.build()
Path('control.fea').write_bytes(data)
if sys.argv[1]=='extended':
    ref=[]
    for l in range(4):
        grid=(-700,-900,97+31*l,71+11*l,3,2)
        rows=[]
        for i in range(6):
            fs=mod.source(l,i,grid)
            if fs:
                rows.append([i,[[f.kind,f.flags,f.subtype,f.anchor,f.mask,
                    f.label.hex(),f.points] for f in fs]])
        ref.append(rows)
    print(json.dumps(ref))
"""
READ="""
import json,sys
from pathlib import Path
from struct import unpack_from
sys.path.insert(0,str(Path.cwd()))
from inner_audit import audit
d=Path('control.fea').read_bytes()
levels=audit(d,geometry=True)
mutations={'trailing':d+b'!', 'truncated':d[:-1]}
for l in range(4):
    h=100+76*l
    nx,ny=unpack_from('>II',d,h+24)
    start,=unpack_from('>I',d,h+72)
    for what,off in [('row_count',start+9),('terminal_count',start+10*nx*ny+9),
                     ('level_offset',h+75)]:
        altered=bytearray(d);altered[off]^=1
        mutations[f'{l}_{what}']=bytes(altered)
for name,bad in mutations.items():
    try:audit(bad,geometry=True)
    except ValueError:continue
    raise RuntimeError(name+' not rejected')
print(json.dumps(dict(levels=levels,rejected=sorted(mutations))))
"""

def invoke(code, files, *args):
    with TemporaryDirectory() as tmp:
        for name,blob in files.items():
            Path(tmp,name).write_bytes(blob)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',code,*args],
            env={},cwd=tmp,stdout=subprocess.PIPE,check=True,timeout=30)
        return Path(tmp,'control.fea').read_bytes(),json.loads(result.stdout or b'null')

def check(folder, entry):
    ws={n:(folder/n).read_bytes() for n in (*WRITERS,entry)}
    reader=(folder/READER).read_bytes()
    a,ref=invoke(BUILD,ws,Path(entry).stem)
    b,other=invoke(BUILD,ws,Path(entry).stem)
    if not a or a!=b or ref!=other:raise ValueError('non-repeatable')
    raw,result=invoke(READ,{READER:reader,'control.fea':a})
    if raw!=a:raise ValueError('reader altered fixture')
    rows=result.pop('levels')
    actual=[row.pop('geometry') for row in rows]
    if entry=='extended.py' and actual!=ref:raise ValueError('source/geometry mismatch')
    sums={k:sum(row[k] for row in rows) for k in ['cells','records','raw','packed','empty']}
    if entry=='extended.py' and sums!=dict(cells=24,records=51,raw=4,packed=12,empty=8):
        raise ValueError('extended profile coverage changed')
    if entry=='synthetic_fea.py' and (sums['cells'],sums['records'])!=(16,15):
        raise ValueError('control profile coverage changed')
    return a, dict(result,builds=2,entry=entry,scope='SYNTHETIC_NO_GO',
        geometry_compared=ref is not None, totals=sums,sha256=sha256(a).hexdigest(),
        python=sys.version.split()[0],zlib=zlib.ZLIB_RUNTIME_VERSION,
        sources={k:sha256(v).hexdigest() for k,v in {**ws,READER:reader}.items()})

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('folder',type=Path)
    p.add_argument('output',type=Path)
    p.add_argument('--entry',choices=['extended.py','synthetic_fea.py'],default='extended.py')
    args=p.parse_args()
    data,report=check(args.folder,args.entry)
    args.output.mkdir()
    (args.output/'synthetic.fea').write_bytes(data)
    (args.output/'SHA256SUMS').write_text(report['sha256']+'  synthetic.fea\n',encoding='ascii')
    print(json.dumps(report,indent=2,sort_keys=True))
