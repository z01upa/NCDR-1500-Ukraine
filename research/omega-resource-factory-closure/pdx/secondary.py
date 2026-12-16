"""Check logical PDX +150 against directory and independently delimited rows."""
from struct import unpack_from
from hashlib import sha256
from pathlib import Path
import sys, json

def verify(d):
    if len(d)<158 or d[:16].rstrip(b'\0')!=b'SIEMENS' or d[84:86]!=b'\x1a\0':
        raise ValueError('profile')
    n,idx,total,base=unpack_from('>4I',d,142)
    if not n or idx<158 or idx+12*n!=base or base>=len(d):
        raise ValueError('directory')
    cursor=base
    counted=0
    for i in range(idx,base,12):
        _,size,offset=unpack_from('>3I',d,i)
        end=base+unpack_from('>I',d,i+20)[0] if i+12<base else len(d)
        if cursor!=base+offset or not cursor<end<=len(d) or not size:
            raise ValueError('offset')
        k=0
        while cursor<end:
            for skip in (0,8,0,20):
                term=d.find(b'\0',cursor,end)
                if term<0:raise ValueError('terminator')
                cursor=term+1+skip
            k+=1
        if cursor!=end or k!=size:raise ValueError('bucket rows')
        counted+=k
    if counted!=total:raise ValueError('header total')
    return dict(buckets=n,secondary_rows=counted)

def probe(path):
    from pdx_inspect import inflate
    d=bytearray(inflate(path.read_bytes())[0])
    result=verify(d)
    idx=unpack_from('>I',d,146)[0]
    for pos in (153,idx+7,idx+11):
        d[pos]^=1
        try:verify(d)
        except ValueError:pass
        else:raise AssertionError('mutation accepted')
        d[pos]^=1
    return dict(result,logical_sha256=sha256(d).hexdigest(),rejected_mutations=3)

if __name__=='__main__':
    print(json.dumps({p.name:probe(p) for p in map(Path,sys.argv[1:])},indent=2))
