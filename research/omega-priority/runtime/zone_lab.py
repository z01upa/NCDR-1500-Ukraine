"""Offline, one-zone MP0-only tokenizer fixture. No release or mount semantics."""
from hashlib import sha256
from pathlib import Path
import json,re

MP='06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1'
REV='782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'

def digest(b):return sha256(b).hexdigest()

def bind(mp0):
    mp0=Path(mp0)
    receipt=mp0.with_name('CONFLUENCE_LAB_REVISION.json')
    if mp0.is_symlink() or receipt.is_symlink():raise ValueError('symlink')
    r=receipt.read_bytes()
    if digest(r)!=REV:raise ValueError('different city receipt')
    m=json.loads(r)
    b=mp0.read_bytes()
    if m['candidate_bytes']!=len(b) or m['candidate_sha256']!=MP or digest(b)!=MP:
        raise ValueError('different MP0')
    return {'mp0_sha256':MP,'receipt_sha256':REV,'source_sha256':m['inputs']['source_sha256']}

def encode(key):
    if not key.isascii() or not key.isalpha() or not key.islower() or not 1<=len(key)<=7:raise ValueError('lab key')
    return key.encode('ascii')+b' = DB 0'

def parse(b):
    m=re.fullmatch(rb'([a-z]{1,7}) = DB (0)',b)
    if not m:raise ValueError('expected one MP0-only lab row; no metadata claims')
    return {'key':m[1].decode(),'mask':1<<int(m[2])}

def verify(mp0,target):
    result=bind(mp0)
    p=Path(target)
    if p.is_symlink() or p.name!='ZONE.CFG':raise ValueError('wrong fixture path')
    payload=p.read_bytes()
    fields=parse(payload)
    if fields['key']!='khk':raise ValueError('different lab profile')
    return dict(result,**fields,zone_sha256=digest(payload),zone_bytes=len(payload),
                scope='DETACHED_LAB_ONLY',release='NO_GO',registered=False,DBVersion=None)

def write(mp0,target):
    p=Path(target)
    bind(mp0)
    if p.name!='ZONE.CFG' or p.parent.resolve()==Path(mp0).parent.resolve():raise ValueError('use a separate lab directory')
    with p.open('xb') as f:f.write(encode('khk'))
    return verify(mp0,target)

if __name__=='__main__':
    import argparse
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action',choices=['write','verify'])
    cli.add_argument('mp0',type=Path)
    cli.add_argument('target',type=Path)
    args=cli.parse_args()
    print(json.dumps((write if args.action=='write' else verify)(args.mp0,args.target),indent=2,sort_keys=True))
