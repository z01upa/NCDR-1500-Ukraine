"""Metadata-only optical control from an already-authorized local ISO and pinned inventory."""
import argparse
import ctypes as c
from ctypes.util import find_library
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re

def inspect(iso, manifest, disc_no):
    rows=json.loads(manifest.read_text())['discs']
    matches=[row for row in rows if row['disc']==f'CD_{disc_no}']
    if len(matches)!=1:raise ValueError('disc must exist uniquely in inventory')
    row=matches[0]
    with iso.open('rb') as f:
        actual=file_digest(f,'sha256').hexdigest()
    if actual!=row['sha256']:raise ValueError('ISO SHA does not match private inventory')
    tree=row['inventory']
    if not isinstance(tree,list):raise ValueError('unexpected inventory layout')
    catalog={x['path']:x for x in tree}
    if len(catalog)!=len(tree):raise ValueError('duplicate inventory path')
    candidates=[k for k in catalog if re.fullmatch(r'DB/[A-Z]+\.ABC',k)]
    if len(candidates)!=1:raise ValueError('expected one map ABC')
    names=set([candidates[0],'DB/ZONE.CFG','CDROM.TOC'])
    sw_count=sum(k.startswith('SW/') for k in catalog)
    # ISO parsing only. Do not mount, copy out or run any contents.
    lib=c.CDLL(find_library('archive') or 'libarchive.so.13')
    P=c.c_void_p; I=c.c_int; S=c.c_char_p; Z=c.c_size_t
    def fn(n,r,*a):
        q=getattr(lib,n);q.restype=r;q.argtypes=a;return q
    new=fn('archive_read_new',P)
    support=fn('archive_read_support_format_iso9660',I,P)
    op=fn('archive_read_open_filename',I,P,S,Z)
    nxt=fn('archive_read_next_header',I,P,c.POINTER(P))
    name=fn('archive_entry_pathname',S,P)
    size=fn('archive_entry_size',c.c_int64,P)
    read=fn('archive_read_data',c.c_ssize_t,P,P,Z)
    free=fn('archive_read_free',I,P)
    a=new()
    out={}
    try:
        if not a or support(a)!=0 or op(a,str(iso).encode(),65536)!=0:
            raise ValueError('cannot open ISO read-only')
        h=P();buf=c.create_string_buffer(4096)
        while set(out)!=names:
            status=nxt(a,c.byref(h))
            if status==1:break
            if status!=0:raise ValueError(f'ISO header error {status}')
            key=name(h).decode('ascii')
            if key not in names:continue
            if key in out or not 0<size(h)<4096:raise ValueError('invalid metadata extent')
            chunks=[]
            while True:
                count=read(a,buf,len(buf))
                if count<0:raise ValueError('short metadata read')
                if count==0:break
                chunks.append(buf.raw[:count])
                if sum(map(len,chunks))>=4096:raise ValueError('metadata does not fit')
            data=b''.join(chunks)
            if len(data)!=size(h) or sha256(data).hexdigest()!=catalog[key]['sha256']:
                raise ValueError('metadata differs from manifest')
            out[key]=data
    finally:
        if a:free(a)
    if set(out)!=names:raise ValueError('missing metadata')
    abc=out[candidates[0]]
    ver=abc[64:72].split(b'\0',1)[0].decode('ascii')
    if not re.fullmatch(r'\d+\.\d+\.\d+',ver):raise ValueError('not a reviewed ABC compatibility shape')
    family=abc[32:40].split(b'\0',1)[0].decode('ascii')
    stem=Path(candidates[0]).stem
    left,sep,right=abc[48:64].partition(b'\0')
    marker=left.decode('ascii')
    toc=out['CDROM.TOC'].decode('latin1')
    def field(k):
        found=re.findall(r'^'+k+r':[ \t]*(.+)$',toc,re.M)
        if len(found)!=1:raise ValueError('missing or duplicate TOC field: '+k)
        return found[0].strip()
    toc_version=field('Version')
    db_name,delim,vintage=field('db').partition('(')
    if not delim or not re.fullmatch(r'\d{4}Q[1-4]\)',vintage):raise ValueError('unexpected TOC db label')
    if not re.fullmatch(r'\d+\.\d+\.\d+\.\d+',toc_version):raise ValueError('unexpected TOC version')
    area=field('Area')
    z=out['DB/ZONE.CFG']
    return dict(disc=f'CD_{disc_no}',iso_sha256=actual,metadata_sha_verified=3,
                db_files=sum(k.startswith('DB/') for k in catalog),sw_payload_files=sw_count,
                abc_compatibility=ver,abc_other_revision_unknown=family,
                abc_nonzero_after_product_nul=bool(sep and any(right)),
                toc_volume_matches=field('Volume')==f'CD_{disc_no}',
                toc_product_version=toc_version,toc_namespace_matches_stem=db_name.upper()==stem,
                toc_database_period=vintage[:-1],toc_area_display=area,toc_area_equals_stem=area==stem,
                abc_and_toc_product_agree=marker==stem+toc_version.replace('.','',2),
                zone_stem_and_disc_match=z.startswith(stem.lower().encode()+b' = ') and
                                         re.search(rb'\b\d{4}'+disc_no.encode()+rb'\b',z) is not None,
                native_db_version=None,native_registration=None,image_executed=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path);p.add_argument('manifest',type=Path);p.add_argument('disc')
    a=p.parse_args()
    if not re.fullmatch(r'\d{4}',a.disc):p.error('disc must be four digits')
    print(json.dumps(inspect(a.iso,a.manifest,a.disc),indent=2))
