"""Offline readback, revision and corruption tests. Writes temporary copies only."""
import sys,tempfile
from pathlib import Path
from zone_lab import write,verify

def reject(f,*args):
    try:f(*args)
    except (ValueError,FileExistsError):return
    raise AssertionError('unexpected acceptance')

with tempfile.TemporaryDirectory() as t:
    root=Path(t)
    p=Path(sys.argv[1])
    src=root/'source'
    src.mkdir()
    mp=src/p.name
    rev=src/'CONFLUENCE_LAB_REVISION.json'
    mp.write_bytes(p.read_bytes())
    rev.write_bytes(p.with_name(rev.name).read_bytes())
    a=root/'ZONE.CFG'
    b=root/'second'/'ZONE.CFG'
    b.parent.mkdir()
    r=write(mp,a)
    if write(mp,b)!=r or b.read_bytes()!=a.read_bytes():raise AssertionError('non-deterministic')
    reject(write,mp,a)
    reject(write,mp,src/'ZONE.CFG')
    for corruption in [b'',b'abc = DB 0',b'khk = DB 01',b'khk = DB 0\nkhk = DB 0',b'khk = DB 0\x00',b'khk = DB 0 20261215']:
        b.write_bytes(corruption)
        reject(verify,mp,b)
    rev.write_bytes(rev.read_bytes()+b' ')
    reject(verify,mp,a)
    rev.write_bytes(p.with_name(rev.name).read_bytes())
    mp.write_bytes(mp.read_bytes()[:-1]+bytes([mp.read_bytes()[-1]^1]))
    reject(verify,mp,a)
    print('PASS: repeat build, 10 negative tests')
