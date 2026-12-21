"""Unified, host-only views on SHA-admitted O27 Bundle members (which reuse O26 EditionSession)."""
from contextlib import contextmanager
from dataclasses import dataclass
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import threading
from container_reader_028 import Reader, ZipLogical, FeaReader, need

BASE='9fdc216319a5741e6fb004ab11736f7c62364bac'
REG='research/omega-native-open-blocker-001/omega_absolute_027/provider/regional_session_027.py'
REG_SHA='35855cd561bd604786d6af4c236d092790b4630d57a795d6eb8b1dff5ef33d42'

def baseline(base):
    p=Path(base)/REG
    raw=p.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==REG_SHA,'changed O27 provider')
    name='o028_frozen_regional_session'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,p)
        mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod
        exec(compile(raw,str(p),'exec'),vars(mod))
    return sys.modules[name]

@dataclass(frozen=True)
class Qualified:
    key:str
    sha256:str
    edition_pin:str
    size:int

class Provider:
    def __init__(self,bundle):
        self.bundle=bundle; self.pin=bundle.pin;self._qualified={}; self._lock=threading.RLock()
    def qualify(self,key,expected_sha256):
        """Check real immutable snapshot bytes against external producer SHA, not only the extent-index row."""
        b=self.bundle.bind(key)
        need(b.sha256==expected_sha256 and b.edition_pin==self.pin,'producer digest or edition differs')
        with self._lock:
            if key not in self._qualified:
                with self.bundle.open(b) as f:
                    h=hashlib.sha256();n=0
                    while chunk:=f.read(1<<18):h.update(chunk);n+=len(chunk)
                    need(n==b.size and h.hexdigest()==expected_sha256 and f.read(1)==b'','actual member digest or EOF differs')
                self._qualified[key]=Qualified(key,b.sha256,self.pin,b.size)
            return self._qualified[key]
    def open_member(self,key,expected_sha256=None):
        """Return detached physical bytes unchanged. Without an external SHA the bundle must be independently pinned."""
        if isinstance(key,Qualified):
            need(key==self.qualify(key.key,key.sha256),'foreign edition capability');key=key.key
        else:self.qualify(key,self.bundle.bind(key).sha256 if expected_sha256 is None else expected_sha256)
        return self.bundle.open(key)
    def open_mp0(self,key,*,expected_sha256,rd_count):
        q=self.qualify(key,expected_sha256)
        return Reader(lambda:self.open_member(q),q.size,rd_count=rd_count)
    def open_zip1(self,key,*,expected_sha256):
        q=self.qualify(key,expected_sha256)
        return ZipLogical(self.open_member(q),q.size)
    def open_fea(self,key,*,expected_sha256):
        q=self.qualify(key,expected_sha256)
        return FeaReader(lambda:self.open_member(q),q.size)
    def bind_contract(self,*,edition_pin,geometry_sha256,layout,members):
        """Enforce caller's external physical-generation tuple. Not proof of producer authenticity."""
        need((edition_pin,geometry_sha256,layout)==(self.pin,self.bundle.geometry_sha256,self.bundle.layout),'wrong physical generation')
        return {k:self.qualify(k,expected) for k,expected in members.items()}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('root');p.add_argument('pin')
    sub=p.add_subparsers(dest='op',required=True)
    a=sub.add_parser('mp0-audit');a.add_argument('key');a.add_argument('sha256');a.add_argument('rd_count',type=int)
    a=sub.add_parser('zip1-slice');a.add_argument('key');a.add_argument('sha256');a.add_argument('start',type=int);a.add_argument('size',type=int)
    args=p.parse_args(argv)
    with baseline(args.base).Bundle(args.base,args.root,args.pin) as b:
        v=Provider(b)
        if args.op=='mp0-audit': r=v.open_mp0(args.key,expected_sha256=args.sha256,rd_count=args.rd_count).audit()
        else:
            with v.open_zip1(args.key,expected_sha256=args.sha256) as f:
                need(0<=args.start<=f.size and 0<=args.size<=f.size-args.start,'outside logical extent')
                f.seek(args.start);h=hashlib.sha256();left=args.size
                while left:
                    chunk=f.read(min(65537,left));need(bool(chunk),'short logical extent');left-=len(chunk);h.update(chunk)
                r={'start':args.start,'size':args.size,'slice_sha256':h.hexdigest(),'logical_resource_size':f.size}
        print(json.dumps({'scope':'HOST_LAB_ONLY','edition_pin':b.pin,'result':r},sort_keys=True))
if __name__=='__main__':main()
