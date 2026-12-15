"""Compare two owner's single-track raw captures without mounting them."""
import argparse, hashlib, json, os, stat, re
from pathlib import Path
import integrity

def require(ok, message):
    if not ok:
        raise ValueError(message)

def open_regular(path, cap):
    require(stat.S_ISREG(path.lstat().st_mode),'not a regular file')
    f = os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb')
    s = os.fstat(f.fileno())
    if not stat.S_ISREG(s.st_mode) or not 0<s.st_size<=cap:
        f.close()
        raise ValueError('invalid capture or sidecar size')
    return f

def layout(folder):
    with open_regular(folder/'disc.cue',65536) as f:
        lines=[line.strip() for line in f.read().decode('utf-8-sig').splitlines() if line.strip()]
    require(len(lines) in (3,4) and lines[0]=='FILE "disc.bin" BINARY','unsupported file layout')
    require(lines[1] in ('TRACK 01 MODE1/2352','TRACK 01 MODE2/2352'),'unsupported track')
    if len(lines)==4:
        require(lines[2]=='INDEX 00 00:00:00','unsupported pre-index')
    m=re.fullmatch(r'INDEX 01 ([0-9]{2}):([0-5][0-9]):([0-9]{2})',lines[-1])
    require(m and int(m[3])<75,'bad index')
    offset=(int(m[1])*60+int(m[2]))*75+int(m[3])
    require(bool(offset)==(len(lines)==4),'inconsistent INDEX 00')
    return int(lines[1][13]),offset

def msf(n):
    m,t=divmod(n+150,4500);s,f=divmod(t,75)
    require(m<100,'MSF overflow')
    return bytes((i//10)*16+i%10 for i in (m,s,f))

def snapshot(f):
    s=os.fstat(f.fileno())
    return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns

def compare(a,b):
    mode,index=layout(a)
    require(layout(b)==(mode,index),'different layouts')
    h=hashlib.sha256(); logical=hashlib.sha256()
    with open_regular(a/'disc.bin',1280<<20) as x, open_regular(b/'disc.bin',1280<<20) as y:
        one,two=snapshot(x),snapshot(y)
        require(one[:2]!=two[:2],'same inode')
        count,tail=divmod(one[2],2352)
        require(not tail and count>index and two[2]==one[2],'sizes or index')
        for i in range(count):
            u=x.read(2352)
            require(len(u)==2352 and u==y.read(2352),f'different/short frame {i}')
            h.update(u)
            if i<index: continue
            require(u[12:15]==msf(i-index),f'unexpected MSF at frame {i}')
            status=integrity.verify(u,mode)
            require(status=='OK',f'{status} at frame {i}')
            off=16 if mode==1 else 24
            logical.update(u[off:off+2048])
        require((one,two)==(snapshot(x),snapshot(y)),'capture changed')
    return dict(raw_sha256=h.hexdigest(),logical_sha256=logical.hexdigest(),index01=index,
                data_frames=count-index,mode=mode,release='NO_GO',physical_compatibility='UNVERIFIED',
                provenance='OWNER_REVIEW_REQUIRED',preindex='COMPARED_ONLY')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('a',type=Path);p.add_argument('b',type=Path)
    args=p.parse_args()
    try:
        r=compare(args.a,args.b)
        import sector_source
        tree=sector_source.inspect(args.a/'disc.bin','MODE%d/2352'%r['mode'],r['index01'])
        require(tree['sha256']==r['raw_sha256'],'inventory capture differs')
        r['iso_primary']=tree['inventory']
        print(json.dumps(r,indent=2))
    except (ValueError,EOFError,OSError) as e:
        p.error(str(e))
