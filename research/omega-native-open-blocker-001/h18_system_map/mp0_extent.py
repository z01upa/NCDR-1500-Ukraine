"""Optional author-only +90 extent post-pass. No native header promotion."""
import hashlib,json,struct,sys
from pathlib import Path

def payload_extent(data):
    if len(data)<114 or data[:13]!=b'(*$SIEMENS&^)': raise ValueError('not MP0')
    n=struct.unpack_from('<H',data,112)[0]; start=114+28*n
    if not n or n!=struct.unpack_from('<I',data,86)[0] or start>=len(data):
        raise ValueError('inconsistent catalog extent')
    if any(data[114+24*n:start]): raise ValueError('unknown catalog trailer')
    spans=[]
    for i in range(n):
        off,raw,stored=struct.unpack_from('<IHH',data,114+24*i+16)
        if not raw or not stored: raise ValueError('empty catalog span')
        spans.append((off,stored))
    cursor=start
    for off,stored in sorted(spans):
        if off!=cursor or cursor+stored>len(data): raise ValueError('invalid MP0 span partition')
        cursor+=stored
    if cursor!=len(data) or cursor-start>0xffffffff: raise ValueError('payload extent mismatch')
    return cursor-start

def with_lab_extent(data):
    if data[13:86]!=b'NO_GO'+bytes(68): raise ValueError('not a detached NON_DRIVABLE header')
    extent=payload_extent(data); old=struct.unpack_from('<I',data,90)[0]
    if old not in (0,extent): raise ValueError('unexpected +90')
    return data[:90]+struct.pack('<I',extent)+data[94:]

def run(author, origs):
    a=author.read_bytes()
    if hashlib.sha256(a).hexdigest()!='baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688':
        raise ValueError('wrong author input')
    count=[]
    for p in origs:
        b=p.read_bytes(); extent=payload_extent(b)
        assert struct.unpack_from('<I',b,90)[0]==extent
        try: with_lab_extent(b)
        except ValueError: pass
        else: raise ValueError('accepted OEM source for writing')
        count.append(dict(sha256=hashlib.sha256(b).hexdigest(),extent=extent))
    out=with_lab_extent(a)
    assert out==with_lab_extent(out)
    changed=[i for i,(before,after) in enumerate(zip(a,out,strict=True)) if before!=after]
    assert changed==[90,91,92] and out[64:80]==bytes(16)
    bad=[a[:-1],a+b'X',a[:90]+b'\x01'+a[91:],a[:64]+b'4.4.3'+a[69:]]
    for x in bad:
        try: with_lab_extent(x)
        except ValueError: pass
        else: raise ValueError('accepted negative author control')
    return dict(scope='derived_extent_only_no_native_claim',originals=count,changed_offsets=changed,
                out_sha256=hashlib.sha256(out).hexdigest(),author_extent=payload_extent(out),
                negative_author_controls=len(bad),release='NO_GO')

if __name__=='__main__':
    p=list(map(Path,sys.argv[1:]))
    print(json.dumps(run(p[0],p[1:]),sort_keys=True))
