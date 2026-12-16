#!/usr/bin/env python3
"""Offline, read-only ISO9660 primary tree inventory; never media acceptance."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

BLOCK=2048
MAX_IMAGE=1024*1024*1024
MAX_DIR=512*1024
MAX_ENTRIES=8000
MAX_DEPTH=16
DB_MANIFEST_SHA='bb4c202540ad4a32a0f04b9253ee57eb42e397aa8242187cd0bcae37e5382c75'


def demand(ok,message):
    if not ok:
        raise ValueError(message)


def dual(buf,pos,width):
    demand(pos+2*width<=len(buf),'truncated dual-endian field')
    a=int.from_bytes(buf[pos:pos+width],'little')
    b=int.from_bytes(buf[pos+width:pos+2*width],'big')
    demand(a==b,'dual-endian field mismatch')
    return a


def read_at(f,pos,length):
    f.seek(pos)
    buf=f.read(length)
    demand(len(buf)==length,'truncated image data')
    return buf


def record(buf,blocks):
    demand(len(buf)>=34 and buf[0]==len(buf) and buf[1]==0,'directory record bound/extended attributes')
    n=buf[32]
    end=33+n+(n%2==0)
    demand(n>0 and end<=len(buf),'bad file identifier length')
    demand(n%2!=0 or buf[end-1]==0,'malformed identifier padding')
    demand(not any(buf[end:]),'nonzero System Use not supported (e.g. Rock Ridge)')
    flags=buf[25]
    demand(flags & ~3==0 and buf[26:28]==bytes(2) and dual(buf,28,2)==1,
           'unsupported ISO9660 record flags, interleave, or volume sequence')
    lba,size=dual(buf,2,4),dual(buf,10,4)
    demand(lba<blocks and lba*BLOCK+size<=blocks*BLOCK,'record extent outside declared image')
    isdir=bool(flags&2)
    raw=buf[33:33+n]
    if raw in (bytes(1),b'\x01'):
        demand(isdir,'dot identifier not a directory')
        return ('.' if raw==bytes(1) else '..'),(lba,size,isdir)
    if isdir:
        demand(re.fullmatch(rb'[A-Z0-9_][A-Z0-9_.-]*',raw) is not None,'unsupported directory identifier')
    else:
        demand(re.fullmatch(rb'[A-Z0-9_][A-Z0-9_.-]*(?:;1)?',raw) is not None,
               'unsupported file identifier or version')
        raw=raw.removesuffix(b';1').removesuffix(b'.')
    demand(raw not in (b'.',b'..'),'ambiguous path name')
    return raw.decode('ascii'),(lba,size,isdir)


def entries(buf,blocks):
    result={}
    curr=0
    while curr<len(buf):
        n=buf[curr]
        limit=min(len(buf),(curr//BLOCK+1)*BLOCK)
        if not n:
            demand(not any(buf[curr:limit]),'nonzero directory sector padding')
            curr=limit
            continue
        demand(curr+n<=limit,'directory record crosses sector boundary')
        name,r=record(buf[curr:curr+n],blocks)
        demand(name not in result,'duplicate canonical directory identifier: '+name)
        result[name]=r
        curr+=n
    demand(list(result)[:2]==['.','..'],'missing/misplaced dot directory records')
    return result


def extent_digest(f,lba,size):
    f.seek(lba*BLOCK)
    h=hashlib.sha256()
    remaining=size
    while remaining:
        chunk=f.read(min(1024*1024,remaining))
        demand(chunk,'truncated file extent')
        remaining-=len(chunk)
        h.update(chunk)
    return h.hexdigest()


def enumerate_primary(f,image_bytes):
    demand(18*BLOCK<=image_bytes<=MAX_IMAGE and image_bytes%BLOCK==0,'unsupported image size')
    pvd=None
    descriptors=[]
    for sector in range(16,min(64,image_bytes//BLOCK)):
        d=read_at(f,sector*BLOCK,BLOCK)
        demand(d[1:7]==b'CD001\x01','unrecognized ISO9660 descriptor signature')
        kind=d[0]
        demand(kind in (0,1,2,3,255),'unsupported descriptor type')
        descriptors.append({'lba':sector,'type':kind})
        if kind==1:
            demand(pvd is None,'multiple primary descriptors')
            pvd=d
        if kind==255:break
    demand(pvd is not None and descriptors[-1]['type']==255,'no unique primary descriptor/terminator')
    blocks=dual(pvd,80,4)
    demand(blocks*BLOCK==image_bytes and dual(pvd,128,2)==BLOCK,'extent size differs from image size')
    demand(dual(pvd,120,2)==dual(pvd,124,2)==1,'unsupported multi-volume image')
    volume=pvd[40:72].decode('ascii').rstrip(' ')
    demand(volume and volume.isprintable(),'invalid volume ID')
    start=pvd[156]
    name,root=record(pvd[156:156+start],blocks)
    demand(name=='.','primary descriptor has no root directory')
    boundaries=[(0,descriptors[-1]['lba']+1,'volume descriptors and preamble')]
    tables=dual(pvd,132,4)
    if tables:
        used=(tables+BLOCK-1)//BLOCK
        table_lbas=[int.from_bytes(pvd[k:k+4],endian) for k,endian in
                    [(140,'little'),(144,'little'),(148,'big'),(152,'big')]]
        demand(table_lbas[0] and table_lbas[2],'missing primary path table')
        for x in table_lbas:
            if x:
                demand(x+used<=blocks,'path table extends outside volume')
                boundaries.append((x,x+used,'path table'))
    nodes={}
    seen_dirs=set()
    stack=[('',root,root,0)]
    pending_files=[]
    while stack:
        path,r,parent,depth=stack.pop()
        demand(len(nodes)<MAX_ENTRIES and depth<=MAX_DEPTH,'primary tree exceeds inventory cap')
        lba,n,isdir=r
        demand(path not in nodes,'ambiguous repeated pathname')
        if n:
            boundaries.append((lba,lba+(n+BLOCK-1)//BLOCK,path or '/'))
        nodes[path or '/']=dict(lba=lba,size=n,kind='directory' if isdir else 'file')
        if not isdir:
            pending_files.append((path,lba,n))
            continue
        demand(lba not in seen_dirs and 0<n<=MAX_DIR and n%BLOCK==0,'directory alias, cycle, or unsupported directory size')
        seen_dirs.add(lba)
        children=entries(read_at(f,lba*BLOCK,n),blocks)
        demand(children.pop('.')==r and children.pop('..')==parent,'dot extent disagrees with directory hierarchy')
        for child,entry in reversed(list(children.items())):
            full=path+'/'+child
            stack.append((full,entry,r,depth+1))
    ordered=sorted(boundaries)
    for (_,end,label),(start,_,next_label) in zip(ordered,ordered[1:]):
        demand(end<=start,f'extents overlap: {label} versus {next_label}')
    for path,lba,n in pending_files:
        nodes[path]['sha256']=extent_digest(f,lba,n)
    db={name.removeprefix('/DB/'):dict(size=r['size'],sha256=r['sha256'])
        for name,r in nodes.items() if name.startswith('/DB/') and r['kind']=='file'}
    db_nested=sorted(name for name,r in nodes.items() if name.startswith('/DB/') and r['kind']=='directory')
    h=extent_digest(f,0,image_bytes)
    return dict(status='PRIMARY_ISO9660_COMPLETE_READBACK_NOT_MEDIA_AUTHENTICATION',
                scope='Strict primary 2048-byte ISO9660 tree only; supplementary views and path-table semantics not validated.',
                image_bytes=image_bytes,image_sha256=h,volume_identifier=volume,descriptors=descriptors,
                nodes=nodes,logical_db_manifest=db,db_nested_directories=db_nested,
                ncdr_layout_indicator=('ZONE.CFG' in db and any(k.endswith('.MP0') for k in db)),
                required_native_media_evidence='UNKNOWN', physical_acceptance='NOT_TESTED')


def compare_db(result,expected):
    actual=result['logical_db_manifest']
    missing=sorted(expected.keys()-actual.keys())
    extra=sorted(actual.keys()-expected.keys())
    changed=sorted(k for k in actual.keys()&expected.keys() if actual[k]!=expected[k])
    return dict(exact=(not missing and not extra and not changed and not result['db_nested_directories']),
                missing=missing,extra=extra,content_changed=changed,
                nested_directories=result['db_nested_directories'])


def from_regular(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        before=os.fstat(fd)
        demand(stat.S_ISREG(before.st_mode),'optical input must be a regular non-symlink file')
        out=enumerate_primary(f,before.st_size)
        after=os.fstat(fd)
        attrs=('st_size','st_mtime_ns','st_ctime_ns')
        demand(all(getattr(before,k)==getattr(after,k) for k in attrs),'image changed during read')
        return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('existing_image',type=Path)
    p.add_argument('--stock-manifest',type=Path)
    p.add_argument('--stock-region')
    p.add_argument('--require-media',action='store_true')
    a=p.parse_args()
    try:
        demand(bool(a.stock_manifest)==bool(a.stock_region),'supply both stock manifest and region')
        result=from_regular(a.existing_image)
        if a.stock_manifest:
            with a.stock_manifest.open('rb') as f:raw=f.read(128*1024)
            demand(hashlib.sha256(raw).hexdigest()==DB_MANIFEST_SHA,'not the pinned expanded DB manifest')
            regions=json.loads(raw)['original_expanded_db_sets']
            demand(a.stock_region in regions,'unknown stock region')
            result['expanded_stock_db_identity']={'stock_region':a.stock_region,'manifest_sha256':DB_MANIFEST_SHA,
                                                   **compare_db(result,regions[a.stock_region])}
        print(json.dumps(result,sort_keys=True,indent=2))
        if a.stock_manifest and not result['expanded_stock_db_identity']['exact']:return 1
        return 2 if a.require_media else 0
    except (ValueError,OSError,KeyError,struct.error) as failure:
        print('ISO inventory rejected: '+str(failure),file=sys.stderr)
        return 1

if __name__=='__main__':raise SystemExit(main())
