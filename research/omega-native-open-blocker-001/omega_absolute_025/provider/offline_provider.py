"""Verified host-side edition files. Never calls Siemens, W32A or CDFS."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from types import MappingProxyType

SCHEMA = 'ncdr.offline-edition/1'
CHUNK = 1 << 20
MAX_READ = 8 << 20
HEX = re.compile(r'[0-9a-f]{64}')
TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,159}')

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def unique_obj(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, 'duplicate manifest JSON member')
        out[k] = v
    return out

def manifest_bytes(path):
    with Path(path).open('rb') as f:
        b = f.read(4 * CHUNK + 1)
        require(len(b) <= 4 * CHUNK, 'metadata limit (not a resource size limit)')
        return b

def relative(s):
    require(type(s) is str and all(TOKEN.fullmatch(x) for x in s.split('/')), 'bad relative pathname')
    return s.split('/')

@contextmanager
def open_regular(root_fd, names):
    d = os.dup(root_fd)
    try:
        for n in names[:-1]:
            nextfd = os.open(n, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=d)
            os.close(d)
            d = nextfd
        fd = os.open(names[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=d)
        with os.fdopen(fd, 'rb') as f:
            require(stat.S_ISREG(os.fstat(fd).st_mode), 'not a regular file')
            yield f
    finally:
        os.close(d)

class Resource:
    """Immutable private snapshot and independent file position; use as a context."""
    def __init__(self, snapshot, size):
        self._fp = snapshot
        self._size = size

    @property
    def size(self):
        return self._size

    def read(self, n):
        require(type(n) is int and 0 <= n <= MAX_READ, 'invalid read size')
        return self._fp.read(min(n, self.size - self.tell()))

    def tell(self):
        return self._fp.tell()

    def seek(self, offset):
        require(type(offset) is int and 0 <= offset <= self.size, 'outside logical file')
        return self._fp.seek(offset)

    def close(self):
        self._fp.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

class Provider:
    """Open a trusted local directory using a separately supplied SHA-256 manifest pin."""
    def __init__(self, root, manifest_path, pin):
        b = manifest_bytes(manifest_path)
        require(HEX.fullmatch(pin) and hashlib.sha256(b).hexdigest() == pin, 'manifest SHA mismatch')
        m = json.loads(b.decode('utf-8'), object_pairs_hook=unique_obj)
        require(type(m) is dict and set(m) == {'schema','kind','edition','files'} and m['schema'] == SCHEMA, 'unknown manifest')
        require(m['kind'] in ('licensed-original-offline','authored-lab'), 'unknown origin class')
        require(type(m['edition']) is str and TOKEN.fullmatch(m['edition']), 'bad edition label')
        require(type(m['files']) is list and 0 < len(m['files']) <= 100000, 'invalid member list')
        files = {}
        paths = set()
        for row in m['files']:
            require(type(row) is dict and set(row) == {'key','path','size','sha256'}, 'bad member schema')
            key, path, size, sha = (row[k] for k in ('key','path','size','sha256'))
            require(type(key) is str and TOKEN.fullmatch(key) and key not in files, 'invalid/duplicate key')
            relative(path)
            require(path not in paths and type(size) is int and 0 <= size < 2**63 and
                    type(sha) is str and HEX.fullmatch(sha), 'bad member metadata')
            files[key] = (path,size,sha)
            paths.add(path)
        self.files = MappingProxyType(files)
        self.pin, self.kind, self.edition = pin, m['kind'], m['edition']
        self._root = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)

    def open(self, key):
        if self._root is None:
            raise ValueError('provider closed')
        if key not in self.files:
            raise FileNotFoundError('key absent from edition manifest')
        path, size, sha = self.files[key]
        snapshot = tempfile.TemporaryFile('w+b')
        try:
            with open_regular(self._root, relative(path)) as src:
                require(os.fstat(src.fileno()).st_size == size, 'member size mismatch')
                h = hashlib.sha256()
                left = size
                while left:
                    chunk = src.read(min(CHUNK,left))
                    require(chunk, 'unexpected end of member')
                    left -= len(chunk)
                    h.update(chunk)
                    snapshot.write(chunk)
                require(not src.read(1) and h.hexdigest() == sha, 'member digest/extent mismatch')
            snapshot.seek(0)
            return Resource(snapshot,size)
        except BaseException:
            snapshot.close()
            raise

    def close(self):
        if self._root is not None:
            os.close(self._root)
            self._root = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

def probe(provider,key):
    """Two complete, byte-compared opens plus bounded tail, EOF and offset checks."""
    size = provider.files[key][1]
    with provider.open(key) as a, provider.open(key) as b:
        head = a.read(64)
        require(b.tell() == 0 and b.read(64) == head, 'independent cursor/first read failed')
        h = hashlib.sha256(head)
        while a.tell() < size:
            x = a.read(min(CHUNK,size-a.tell()))
            require(x and b.read(len(x)) == x, 'reopens differ')
            h.update(x)
        require(h.hexdigest() == provider.files[key][2], 'full readback mismatch')
        require(a.read(1) == b.read(1) == b'', 'EOF mismatch')
        tail_start = max(0, size - 11)
        a.seek(tail_start)
        tail = a.read(64)
        require(len(tail) == size-tail_start and a.read(64) == b'', 'bounded tail mismatch')
    return {'key':key,'size':size,'first_read_bytes':len(head),'remaining_bytes':size-len(head),
            'sha256':h.hexdigest(),'first_sha256':hashlib.sha256(head).hexdigest(),
            'tail_sha256':hashlib.sha256(tail).hexdigest(),'two_independent_opens_equal':True}

def audit(p, key=None):
    entries = [probe(p,k) for k in ([key] if key is not None else sorted(p.files))]
    return {'schema':'ncdr.offline-audit/1','scope':'HOST_ONLY','edition':p.edition,'kind':p.kind,
            'manifest_sha256':p.pin,'count':len(entries),'bytes':sum(e['size'] for e in entries),
            'entries':entries,'native_observations':0,'release':'BLOCKER 001 / NO_GO'}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd',required=True)
    for name in ('verify','probe'):
        p = sub.add_parser(name)
        p.add_argument('root',type=Path); p.add_argument('manifest',type=Path)
        if name == 'probe': p.add_argument('key')
        p.add_argument('--pin',required=True)
    a = parser.parse_args(argv)
    try:
        with Provider(a.root,a.manifest,a.pin) as p: print(json.dumps(audit(p,getattr(a,'key',None)),sort_keys=True))
    except (OSError,ValueError,TypeError,KeyError) as e:
        print('offline edition refused: '+str(e),file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':
    raise SystemExit(main())
