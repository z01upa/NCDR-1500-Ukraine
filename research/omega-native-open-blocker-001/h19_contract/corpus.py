"""Read only the MP0 header of each selected SHA-pinned regional ISO."""
from hashlib import file_digest,sha256
import json,struct,sys
from pathlib import Path
def run(h6, paths):
    sys.path.insert(0,str(h6.resolve()))
    from audit_original_headers import ISOS, directory, entry, read
    result=[]
    for id,path in sorted(paths.items()):
        with Path(path).open('rb') as f:
            digest=file_digest(f,'sha256').hexdigest()
            if digest!=ISOS[id]:raise ValueError('not the pinned original')
            pvd=read(f,32768,2048)
            if pvd[:7]!=b'\x01CD001\x01':raise ValueError('not ISO9660')
            db=directory(f,directory(f,entry(pvd[156:]))['DB'])
            [(name,(offset,extent))]=[(n,v) for n,v in db.items() if n.endswith('.MP0')]
            b=read(f,offset,114)
        role,count,payload=struct.unpack_from('<HII',b,84)
        result.append(dict(id=id,iso_sha256=digest,resource=name,header_sha256=sha256(b).hexdigest(),
          label32=b[32:48].split(b'\0')[0].decode('ascii'),edition48=b[48:64].split(b'\0')[0].decode('ascii'),
          version64=b[64:80].hex(),role84=role,count86=count,payload90=payload,
          size90_matches=payload==extent-114-28*count))
    return result
if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1]),dict(p.split('=',1) for p in sys.argv[2:])),sort_keys=True))
