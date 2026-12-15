"""Read-only raw CD sector validation. ECMA-130 §14 and Annex A (Mode 1)."""
import argparse, hashlib, json, os, stat
SYNC=b'\0'+b'\xff'*10+b'\0'
def xtime(v):return ((v<<1)^(0x11d if v&128 else 0))&255
F=bytes(map(xtime,range(256)))
def edc(x):
    c=0
    for a in x:c=(c>>8)^T[(c^a)&255]
    return c
def table(a):
    for _ in range(8):a=(a>>1)^(0xd8018001 if a&1 else 0)
    return a
T=tuple(map(table,range(256)))
def parity(src,dest,m,n,mult,inc):
    width=m*n
    for i in range(m):
        j=(i//2)*mult+(i%2)
        xor=horner=0
        for _ in range(n):
            u=src[j]
            xor^=u
            horner=F[horner]^u
            j=(j+inc)%width
        a,b=dest[i],dest[i+m]
        if xor^a^b or F[F[horner]^a]^b:return False
    return True
def verify(frame,mode):
    if mode not in (1,2) or len(frame)!=2352 or frame[:12]!=SYNC or frame[15]!=mode:return 'SYNC_MODE'
    if mode==2 and (frame[16:20]!=frame[20:24] or frame[18]&32):return 'NOT_XA_FORM1'
    if mode==1 and any(frame[2068:2076]):return 'MODE1_RESERVED'
    a,b=(0,2064) if mode==1 else (16,2072)
    if edc(frame[a:b])!=int.from_bytes(frame[b:b+4],'little'):return 'EDC'
    src=(frame[12:] if mode==1 else bytes(4)+frame[16:])
    if not parity(src[:2064],src[2064:2236],86,24,2,86):return 'ECC_P'
    if not parity(src[:2236],src[2236:],52,43,86,88):return 'ECC_Q'
    return 'OK'
def inspect(path,mode,index01=0,limit=None):
    h=hashlib.sha256()
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        before=os.fstat(f.fileno()); length,tail=divmod(before.st_size,2352)
        if not stat.S_ISREG(before.st_mode) or tail or before.st_size>1280*1024**2 or not 0<=index01<length:
            raise ValueError('expected regular complete raw track and valid INDEX 01')
        count=length-index01 if limit is None else min(limit,length-index01)
        if count<=0:raise ValueError('positive sector budget required')
        f.seek(index01*2352);bad={};first_errors=[]
        for i in range(count):
            frame=f.read(2352)
            if len(frame)!=2352:raise EOFError('sector changed during read')
            h.update(frame)
            status=verify(frame,mode)
            if status!='OK':
                bad[status]=bad.get(status,0)+1
                if len(first_errors)<64:first_errors.append([i,status])
        after=os.fstat(f.fileno())
        if any(getattr(before,k)!=getattr(after,k) for k in ('st_size','st_mtime_ns','st_ctime_ns')):
            raise ValueError('capture changed')
    return dict(mode=mode,index01=index01,frames_checked=count,track_frames=length-index01,window_sha256=h.hexdigest(),bad=bad,first_errors=first_errors,whole_track=count==length-index01,physical_compatibility='UNVERIFIED')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('capture')
    p.add_argument('--mode',type=int,choices=(1,2),required=True)
    p.add_argument('--index01',type=int,required=True)
    p.add_argument('--limit',type=int)
    a=p.parse_args()
    r=inspect(a.capture,a.mode,a.index01,a.limit)
    print(json.dumps(r,indent=2))
    raise SystemExit(bool(r['bad']))
