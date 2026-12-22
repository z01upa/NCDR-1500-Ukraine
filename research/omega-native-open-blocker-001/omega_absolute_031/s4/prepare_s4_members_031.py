"""Verify allow-listed ISO and MP0 pins before atomically publishing private MP0 members."""
from pathlib import Path
import argparse, hashlib, json, os, sys, mmap
def prepare(base, src, dest):
    mod=base/'research/omega-native-open-blocker-001/map_factory_001'
    sys.path.insert(0,str(mod))
    import heldout_uk as h
    dest.mkdir(exist_ok=True,parents=True)
    found=[]
    for manifest in sorted(mod.glob('original_cd_*.json')):
        ref=json.loads(manifest.read_bytes()); label=ref['label']; target=dest/(label+'.MP0')
        if target.exists():
            if hashlib.file_digest(target.open('rb'),'sha256').hexdigest()!=ref['mp0_sha256']:raise ValueError('incorrect staged member')
            continue
        for original in src.rglob('*.iso'):
            if label not in original.name or '7190' in original.name:continue
            with original.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as disc:
                at=16*h.SECTOR;exact_label=disc[at+40:at+72].rstrip(b' ').decode('ascii')
                if disc[at:at+7]!=b'\x01CD001\x01' or h.both(disc,at+128,2)!=h.SECTOR or exact_label.upper()!=label:raise ValueError('volume identity')
                if hashlib.sha256(disc).hexdigest()!=ref['original_iso_sha256']:raise ValueError('pinned source mismatch')
                root=h.directory(disc,h.entry(disc,at+156)); db=[v for k,v in root.items() if k.upper()==b'DB']
                if len(db)!=1:raise ValueError('ambiguous DB directory')
                names=h.directory(disc,db[0]);found_members=[e for k,e in names.items() if k.upper().endswith(b'.MP0') and not e[3]&2]
                if len(found_members)!=1:raise ValueError('ambiguous geometry member')
                name,off,length,_=found_members[0]
                if ('DB/'+name.decode('ascii')).upper()!=ref['mp0_member'].upper():raise ValueError('wrong member')
                with memoryview(disc)[off:off+length] as mp:
                    if hashlib.sha256(mp).hexdigest()!=ref['mp0_sha256']:raise ValueError('member pin mismatch')
                    pending=dest/(label+'.'+str(os.getpid())+'.MP0.tmp')
                    with pending.open('wb') as into:into.write(mp)
                    os.replace(pending,target);found.append(label)
            break
    return found
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('src',type=Path);p.add_argument('dest',type=Path);a=p.parse_args()
    print(json.dumps(prepare(a.base.resolve(),a.src,a.dest)))
