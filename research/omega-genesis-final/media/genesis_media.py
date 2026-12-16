"""Read-only stock ISO comparison. No extraction or runtime registration."""
import argparse, collections, hashlib, json, re, threading
from pathlib import Path
import primary_tree
from optical_paths import read_image

LOCK=threading.Lock()
def inventory(path,allow_unversioned=False):
    """Opt in to stock identifier form without a ;1 suffix only."""
    with LOCK:
        original=primary_tree.record
        def accepting(buf,blocks):
            if (len(buf)>=34 and buf[0]==len(buf) and not(buf[25]&2)
                and re.fullmatch(rb'[A-Z0-9_][A-Z0-9_.-]*',buf[33:33+buf[32]])):
                n=buf[32];end=33+n+(n%2==0)
                if end>len(buf) or (n%2==0 and buf[end-1]):raise ValueError('bad identifier padding')
                extended=buf[:32]+bytes([n+2])+buf[33:33+n]+b';1'+buf[33+n:]
                if len(extended)>255:raise ValueError('identifier record too long')
                return original(bytes([len(extended)])+extended[1:],blocks)
            return original(buf,blocks)
        if allow_unversioned:primary_tree.record=accepting
        try:return read_image(path)
        finally:primary_tree.record=original

def audit(image,extracted):
    i=inventory(image,True)
    files={k:(v['size'],v['sha256']) for k,v in i['nodes'].items() if v['kind']=='file'}
    verified=None
    if extracted.is_dir():
        other={}
        for p in extracted.rglob('*'):
            if p.is_symlink():raise ValueError('symlink in extracted tree')
            if p.is_file():
                with p.open('rb') as f:
                    other['/'+p.relative_to(extracted).as_posix()]=(p.stat().st_size,hashlib.file_digest(f,'sha256').hexdigest())
        verified=dict(matches=sum(other.get(k)==v for k,v in files.items()),
                      missing=len(files.keys()-other.keys()),extra=len(other.keys()-files.keys()),
                      mismatched=sum(files[k]!=other[k] for k in files.keys()&other.keys()))
    exts=collections.Counter(Path(p).suffix for p in files if p.startswith('/DB/'))
    meta=[p for p in files if Path(p).name.lower()=='metainfo.xml']
    required=set('.MP0 .RT .RD .CTY .CT .CL .RL .IOF .IL .FEA .PDX'.split())
    signature=i['ncdr_layout_indicator'] and required<=exts.keys()
    abc=[]
    with image.open('rb') as img:
        for p in sorted(files):
            if p.startswith('/DB/') and p.endswith('.ABC'):
                r=i['nodes'][p]
                img.seek(r['lba']*2048+64)
                f=img.read(8).split(b'\0',1)[0] if r['size']>=72 else b''
                abc.append(f.decode('ascii') if re.fullmatch(rb'\d+\.\d+\.\d+',f) else None)
    update=i['volume_identifier']=='CD_7190' or bool(re.search(r'\bCD[_ ]?7190\b',image.name))
    return dict(volume=i['volume_identifier'],sha256=i['image_sha256'],bytes=i['image_bytes'],
                files=len(files),directory_path_tables_equal=i['path_topology']['directories'],extraction=verified,
                supplementary_descriptors=sum(x['type']==2 for x in i['descriptors']),
                zone_and_mp0=i['ncdr_layout_indicator'],all_standard_map_resources=signature,
                db_extensions=dict(exts),static_abc_compatibility_fields=abc,metainfo_count=len(meta),
                known_update_isolation=update,stock_runtime_verified=False,DBVersion=None,release='NO_GO')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('input',type=Path);p.add_argument('stock',type=Path)
    a=p.parse_args();out=[]
    for path in sorted(a.input.glob('*.iso')):
        try:
            m=re.search(r'CD[_ ]?(\d{4})',path.name,re.I)
            out.append(audit(path,a.stock/('CD_'+m[1] if m else '__unassigned__')))
        except (ValueError,OSError,KeyError) as e:
            out.append(dict(source=path.name,known_update_isolation=bool(re.search(r"CD[_ ]?7190",path.name,re.I)),inspection_error=str(e),release='NO_GO'))
    print(json.dumps(out,sort_keys=True,indent=2))
if __name__=='__main__':main()
