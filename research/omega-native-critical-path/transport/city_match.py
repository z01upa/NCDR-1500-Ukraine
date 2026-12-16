"""Read-only structural guard; stock city name comparison is observational."""
from pdx_inspect import inflate, FIELDS, row, require
from struct import unpack_from
from pathlib import Path
import json, sys, hashlib, collections

def check_headers(b,c):
    require(len(b)>=158 and len(c)>=94 and b[:64]==c[:64] and c.startswith(b'SIEMENS\0'), 'dataset')
    require(unpack_from('<H',b,84)==(26,) and unpack_from('<H',c,84)==(3,), 'types')
    n,l=unpack_from('<II',c,86)
    require(n>0 and l==len(c)==94+178*n,'CTY extent')
    return n

def label(c,k,n):
    require(0<=k<n,'city ordinal')
    p=94+178*k+34
    return c[p:p+36].split(b'\0')[0]

def check(path):
    a=path.read_bytes(); d=path.with_suffix('.CTY').read_bytes()
    b=inflate(a)[0]; c=inflate(d)[0]; n=check_headers(b,c)
    h=FIELDS.unpack_from(b,94)
    output={'pdx':hashlib.sha256(a).hexdigest(),'cty':hashlib.sha256(d).hexdigest(),'city_count':n}
    for name,start,end,total in [('primary',h[11],h[13],h[10]),('secondary',h[15],len(b),h[14])]:
        p=start; counts=collections.Counter(); keys=set()
        while p<end:
            r,p=row(b,p,end); k=r.city_key; keys.add(k)
            if k>=n:
                counts['outside']+=1; continue
            city=label(c,k,n)
            counts['exact' if r.city==city else 'before_comma' if r.city==city.split(b',')[0] else 'other']+=1
            if k+1<n and r.city==label(c,k+1,n).split(b',')[0]:counts['shift_plus_one']+=1
        require(p==end,'section extent')
        output[name]=dict(counts,distinct=len(keys),declared=total)
    return output
if __name__=='__main__':
    print(json.dumps([check(Path(x)) for x in sys.argv[1:]],indent=2))
