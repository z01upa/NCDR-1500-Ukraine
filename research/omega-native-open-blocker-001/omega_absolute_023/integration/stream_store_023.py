"""Crash-safe streaming storage for source generations. POSIX; laboratory filesystem only."""
from __future__ import annotations
from contextlib import contextmanager
from pathlib import Path
import errno, fcntl, hashlib, json, os, re, shutil, stat, tempfile, uuid

MARKER = b"OMEGA 023 STREAM SOURCE STORE v1\n"
DIRS = ("objects", "generations", "indexes", "staging")
SHA = re.compile("[0-9a-f]{64}")
TX = re.compile(r"tx-[0-9a-f]{32}")
MARK = "STATE-023"
CHUNK = 1 << 20

def need(ok, why):
    if not ok:
        raise ValueError(why)

def canonical(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",",":"), allow_nan=False)+"\n").encode("utf-8")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def nop(*args): pass

def sha(value):
    need(isinstance(value,str) and SHA.fullmatch(value),"invalid SHA-256")
    return value

def blocksize(n):
    need(type(n) is int and 0 < n <= (16<<20),"invalid transfer block size")
    return n

def checkdir(p):
    need(not p.is_symlink() and p.is_dir(),"unexpected directory: "+str(p))
    return p

def regular(p):
    s=p.lstat()
    need(stat.S_ISREG(s.st_mode),"not a regular file: "+str(p))
    return s

def read_bounded(path,limit=2<<20):
    regular(path)
    with path.open("rb") as f: data=f.read(limit+1)
    need(len(data)<=limit,"metadata exceeds bound")
    return data

def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def write_atomic(path, data):
    fd,t=tempfile.mkstemp(prefix=".atomic-023-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(t,path);syncdir(path.parent)
    finally:
        if os.path.exists(t):os.unlink(t)

def freecheck(path, reserve, extra=0):
    need(type(reserve) is int and reserve>=0 and extra>=0,"invalid disk reservation")
    if shutil.disk_usage(path).free < reserve+extra:
        raise OSError(errno.ENOSPC,"insufficient free space for selected reserve")

def stream(path, out=None, *, block=CHUNK, reserve=0):
    blocksize(block);s=regular(path);h=hashlib.sha256();n=0; since_check=0
    with path.open("rb") as f:
        if out is not None: freecheck(Path(out.name).parent,reserve,s.st_size)
        while True:
            b=f.read(block)
            if not b:break
            if out is not None:
                if since_check>=8*CHUNK:
                    freecheck(Path(out.name).parent,reserve,len(b));since_check=0
                out.write(b);since_check+=len(b)
            n+=len(b);h.update(b)
        after=os.fstat(f.fileno())
    need(s.st_size==n and (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==
         (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns),"source changed while reading")
    return h.hexdigest(),n

class Store:
    def __init__(self,path):
        self.root=Path(path).absolute()
        need(self.root.name.endswith(".SOURCE.NON_DRIVABLE"),"use dedicated .SOURCE.NON_DRIVABLE store")
        need(self.root.resolve()==self.root,"symlink/parent aliases not allowed in store path")
    @contextmanager
    def lock(self,write=False,create=False):
        r=self.root
        if create:
            try:
                r.mkdir(mode=0o700); syncdir(r.parent)
            except FileExistsError:pass
        checkdir(r)
        # Use the directory inode itself. Atomic initialization under this same flock.
        fd=os.open(r,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX if write else fcntl.LOCK_SH)
            if not (r/MARK).exists():
                need(create and write and not any(r.iterdir()),"refuse nonempty or unowned store")
                write_atomic(r/MARK,MARKER)
            need(read_bounded(r/MARK,100)==MARKER,"wrong store identity")
            for name in DIRS:
                p=r/name
                if create and write:p.mkdir(exist_ok=True,mode=0o700)
                checkdir(p)
            yield self
        finally:os.close(fd)
    @contextmanager
    def transaction(self):
        stage=self.root/"staging"/("tx-"+uuid.uuid4().hex)
        stage.mkdir(mode=0o700); (stage/MARK).write_bytes(MARKER); syncdir(stage)
        try:yield stage
        finally: self.cleanup_tx(stage)
    def cleanup_tx(self,p):
        need(p.parent==self.root/"staging" and TX.fullmatch(p.name),"foreign staging path")
        checkdir(p);need(read_bounded(p/MARK,100)==MARKER,"unowned staging directory")
        shutil.rmtree(p)
    def recover(self,apply=False):
        found=[];unrecognized=[]
        with self.lock(write=apply):
            for p in sorted((self.root/"staging").iterdir()):
                if (TX.fullmatch(p.name) and not p.is_symlink() and p.is_dir() and
                    (p/MARK).is_file() and not (p/MARK).is_symlink() and read_bounded(p/MARK,100)==MARKER):
                    found.append(p.name)
                    if apply:self.cleanup_tx(p)
                else:unrecognized.append(p.name)
        return {"orphan_transactions":found,"unrecognized_preserved":unrecognized,"applied":bool(apply)}
    def object(self,key):
        return self.root/"objects"/sha(key)
    def checked(self,rec,block=CHUNK):
        p=self.object(rec["sha256"])
        need(stream(p,block=block)==(rec["sha256"],rec["size"]),"CAS digest/size mismatch")
        return p
    def install(self,p,key,n,*,block=CHUNK):
        dest=self.object(key);record={"sha256":key,"size":n}
        if dest.exists():
            self.checked(record,block);return record
        with p.open("rb") as f:os.fsync(f.fileno())
        os.replace(p,dest);syncdir(dest.parent)
        return record
    def capture(self,source,expected,stage,block,reserve):
        existing=self.object(expected);tmp=stage/"raw"
        if existing.exists():
            h,n=stream(source,block=block);need(h==expected,"input SHA-256 mismatch")
            rec={"sha256":h,"size":n};self.checked(rec,block)
            return rec
        with tmp.open("xb") as f:
            h,n=stream(source,f,block=block,reserve=reserve)
            f.flush();os.fsync(f.fileno())
        need(h==expected,"input SHA-256 mismatch")
        return self.install(tmp,h,n,block=block)
    def generation(self,gid=None,verify=True,block=CHUNK):
        if gid is None:gid=read_bounded(self.root/"ACTIVE",66).decode().strip()
        body=read_bounded(self.root/"generations"/sha(gid))
        need(digest(body)==gid,"generation manifest digest mismatch")
        m=json.loads(body)
        need(m.get("schema")=="omega023-stream-generation-v1" and m.get("release") is False,"wrong generation")
        if verify:
            need(m["provenance"]["sha256"]==m["objects"]["source"]["sha256"],"source manifest mismatch")
            for rec in m["objects"].values():self.checked(rec,block)
        return gid,m
    def commit(self,m):
        body=canonical(m);need(len(body)<=2<<20,"generation metadata limit")
        gid=digest(body);dest=self.root/"generations"/gid
        if dest.exists():need(read_bounded(dest)==body,"corrupt old manifest")
        else:write_atomic(dest,body)
        write_atomic(self.root/"ACTIVE",(gid+"\n").encode())
        return gid

