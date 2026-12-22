"""Read but never rewrite the exact disabled H26 LAB member: same empty shape count is not same bytes."""
from pathlib import Path
import argparse,collections,hashlib,json,struct,sys,zipfile
def run(base,file):
    sys.path.insert(0,str(base/'research/omega-native-open-blocker-001/map_factory_001')); import heldout_uk as h
    with file.open('rb') as f: pin=hashlib.file_digest(f,'sha256').hexdigest()
    if pin!='a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36': raise ValueError('wrong H26 archive')
    with zipfile.ZipFile(file) as z:b=z.read('disabled/DUAL.NON_DRIVABLE.mp0lab')
    digest=hashlib.sha256(b).hexdigest()
    if digest!='824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642':raise ValueError('wrong LAB input')
    class I:decode=h.Image.decode
    i=I();i.mp=b;n=struct.unpack_from('<I',b,86)[0];i.rows=list(h.CAT.iter_unpack(b[114:114+24*n]));c=collections.Counter()
    for p in range(n):
        raw=i.decode(p);off,ns=h.PAIR.unpack_from(raw,40);width=len(raw)-off
        c['S5_rows']+=h.PAIR.unpack_from(raw,20)[1];c[f'S10_count_{ns}_extent_{width}_parcels']+=1
        if ns or width or struct.unpack_from('<H',raw,44)[0]!=width:raise ValueError('not historical H26 empty dialect')
    return {'archive_sha256':pin,'author_MP0_member_sha256':digest,'counts':dict(c),'parcels':n,'lesson':'No shape records: stock n+1 offset-table examples still have a terminal field. Strict H26 has no physical S10 bytes, not comparable by record count alone. This does not identify the native-open cause; leave the artifact untouched.','strict_h26_modified':False}
if __name__=='__main__':
    q=argparse.ArgumentParser();q.add_argument('base',type=Path);q.add_argument('h26',type=Path);a=q.parse_args();print(json.dumps(run(a.base,a.h26),indent=2))
