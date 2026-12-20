"""Persistent, content-addressed transactions for explicitly held maps.

A compiler receives immutable dependency values, not disk path substitutions.
A generation contains a complete snapshot, even when recipe outputs were reused.
Only CURRENT.json makes a generation active; it is replaced under a POSIX lock.
No medium, OEM install, or acceptance gate can be made by this store.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
from tempfile import mkdtemp, NamedTemporaryFile
from types import MappingProxyType
from typing import Callable, Mapping
import zlib

SCOPE = "BLOCKER 001 / NO_GO"
FORMAT = "omega018-non-drivable-recipe-store-v1"
MAX_FILE = 4_000_000
MAX_FILES = 64
MAX_GENERATION = 40_000_000
MAX_CACHE = 4096
INPUT_NAME = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,98}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
HELD_TYPES = (".page",".mp0lab",".logical",".zip1",".fealab",".png")


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",",":"),
                       allow_nan=False)+"\n").encode("ascii")


def parse(raw):
    def unique(pairs):
        d = {}
        for k,v in pairs:
            require(k not in d,"duplicate field: "+k)
            d[k]=v
        return d
    def bad(_): raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad)


def payload(name):
    return (bool(FILENAME.fullmatch(name)) and
            (name.endswith((".json",".txt")) or
             (".NON_DRIVABLE." in name and name.endswith(HELD_TYPES))))


def read(path, limit=MAX_FILE):
    with open_fd(path,os.O_RDONLY) as fd:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_size<=limit,"not a bounded regular file")
        with os.fdopen(os.dup(fd),"rb") as f:
            raw=f.read(limit+1)
        require(len(raw)==s.st_size and len(raw)<=limit,"file changed or oversized")
    return raw


@contextmanager
def open_fd(path, flags):
    fd=os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK,0o600)
    try:
        yield fd
    finally:
        os.close(fd)


def checkdir(p):
    require(p.is_dir() and not p.is_symlink(), "need an ordinary directory: "+p.name)


def fresh(p):
    require(not os.path.lexists(p), "path already exists: "+p.name)


def fsync_dir(p):
    checkdir(p)
    with open_fd(p, os.O_RDONLY|os.O_DIRECTORY) as fd:
        os.fsync(fd)


def write(path, blob):
    with path.open("xb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())


def manifest(files):
    require(type(files) is dict and 1<=len(files)<=MAX_FILES and
            all(type(n) is str and payload(n) and type(v) is bytes and 0<len(v)<=MAX_FILE
                for n,v in files.items()) and sum(map(len,files.values()))<=MAX_GENERATION,
            "invalid or non-held recipe result")
    return {n:{"bytes":len(b),"sha256":sha(b)} for n,b in sorted(files.items())}


def read_outputs(path, expected):
    checkdir(path)
    require(type(expected) is dict and 1<=len(expected)<=MAX_FILES and
            all(type(n) is str and payload(n) for n in expected) and
            {q.name for q in path.iterdir()}==set(expected),"cached file set changed")
    files={n:read(path/n) for n in sorted(expected)}
    require(manifest(files)==expected,"cached file content changed")
    return files


ENV = {"python":list(sys.version_info[:3]),"python_implementation":sys.implementation.name,
       "zlib_build":zlib.ZLIB_VERSION,"zlib_runtime":zlib.ZLIB_RUNTIME_VERSION}


def fingerprint(parts):
    """Hash actual names + source bytes. No caller-provided version token."""
    require(parts and all(type(k) is str and type(v) is bytes for k,v in parts.items()),
            "recipe has no source preimage")
    return sha(encode([ENV,{k:sha(v) for k,v in sorted(parts.items())}]))


@dataclass(frozen=True)
class Recipe:
    name: str
    deps: tuple[str,...]
    source: Mapping[str,bytes]
    compile: Callable[[Mapping[str,Mapping[str,bytes]]],dict[str,bytes]]


def plan(recipes, inputs, targets):
    require(type(inputs) is dict and len(inputs)<=64 and
            all(type(k) is str and INPUT_NAME.fullmatch(k) and type(v) is bytes and
                0<len(v)<=MAX_FILE for k,v in inputs.items()),"invalid immutable input table")
    table={r.name:r for r in recipes}
    require(1<=len(table)==len(recipes)<=64 and not set(inputs)&table.keys() and
            all(INPUT_NAME.fullmatch(r.name) and len(r.deps)==len(set(r.deps)) for r in recipes),
            "duplicate/malformed recipe or input shadow")
    targets=sorted(set(targets))
    require(targets and set(targets)<=table.keys(),"no known target")
    visiting,seen,ordered=set(),set(),[]
    def visit(n):
        if n in seen:
            return
        require(n not in visiting,"cyclic recipe dependency")
        if n in table:
            visiting.add(n)
            for p in sorted(table[n].deps):
                visit(p)
            visiting.remove(n)
            ordered.append(table[n])
        else:
            require(n in inputs,"unknown dependency: "+n)
        seen.add(n)
    for n in targets:
        visit(n)
    require(set(inputs)<=seen,"unconsumed input domain/evidence")
    return ordered,targets


def recipe_key(r, entries):
    upstream=[[n,entries[n]["key"],entries[n]["files"]] for n in sorted(r.deps)]
    return sha(encode([FORMAT,r.name,fingerprint(r.source),upstream]))


class Store:
    def __init__(self, root, *, create=True):
        self.root=Path(root)
        require(self.root.name.endswith(".NON_DRIVABLE"),"store must end in .NON_DRIVABLE")
        checkdir(self.root.parent)
        require(not self.root.is_symlink(),"symlink store")
        if create:
            self.root.mkdir(mode=0o700,exist_ok=True)
        checkdir(self.root)
        self.generations=self.root/"generations"
        self.pointer=self.root/"CURRENT.json"
        self.lock=self.root/"LOCK"
        if create:
            self.generations.mkdir(mode=0o700,exist_ok=True)
        checkdir(self.generations)
        if not create:
            require(self.lock.is_file() and not self.lock.is_symlink(),"incomplete store")

    @contextmanager
    def locked(self, writable):
        with open_fd(self.lock,os.O_RDWR|os.O_CREAT) as fd:
            require(stat.S_ISREG(os.fstat(fd).st_mode),"store lock is not an ordinary file")
            fcntl.flock(fd,fcntl.LOCK_EX if writable else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(fd,fcntl.LOCK_UN)

    def state(self):
        if not os.path.lexists(self.pointer):
            return None,{}
        r=parse(read(self.pointer))
        require(type(r) is dict and set(r)=={"format","current","cache"} and r["format"]==FORMAT and
                bool(HASH.fullmatch(r["current"])) and type(r["cache"]) is dict and
                len(r["cache"])<=MAX_CACHE,"invalid store pointer")
        for k,v in r["cache"].items():
            require(type(v) is list and len(v)==2 and HASH.fullmatch(k) and HASH.fullmatch(v[0]) and
                    INPUT_NAME.fullmatch(v[1]),"invalid cached stage reference")
        return r["current"],r["cache"]

    def generation(self, key):
        require(type(key) is str and HASH.fullmatch(key),"invalid generation")
        d=self.generations/key
        checkdir(d)
        raw=read(d/"MANIFEST.json")
        require(sha(raw)==key,"generation manifest does not match content ID")
        r=parse(raw)
        require(r["format"]==FORMAT and r["status"]==SCOPE and r["media_created"] is False and
                r["gates_promoted"]==[] and type(r["stages"]) is dict and
                all(type(n) is str and INPUT_NAME.fullmatch(n) for n in r["stages"]),
                "invalid generation manifest")
        checkdir(d/"stages")
        require({p.name for p in (d/"stages").iterdir()}==set(r["stages"]) and
                {p.name for p in d.iterdir()}=={"stages","MANIFEST.json"},"generation members changed")
        return d,r

    def cached(self, where, name, key):
        generation,n=where
        require(n==name,"cached recipe-name disagreement")
        directory,receipt=self.generation(generation)
        stage=receipt["stages"][name]
        require(stage["key"]==key,"cache index does not target exact recipe key")
        return read_outputs(directory/"stages"/n,stage["files"])

    def current(self):
        with self.locked(False):
            key,_=self.state()
            require(key is not None,"no held generation committed")
            d,r=self.generation(key)
            for n,p in r["stages"].items():
                read_outputs(d/"stages"/n,p["files"])
            return key,d,r

    def build(self, recipes, inputs, targets, *, verify=None):
        ordered,targets=plan(recipes,inputs,targets)
        with self.locked(True):
            former,index=self.state()
            # Refuse a broken active result before change, even if recipes miss.
            if former is not None:
                active,active_manifest=self.generation(former)
                for name,item in active_manifest["stages"].items():
                    read_outputs(active/"stages"/name,item["files"])
            produced={n:{"INPUT.json":b} for n,b in inputs.items()}
            entries={n:{"key":sha(encode(["input",n,sha(b)])),
                        "files":{"INPUT.json":{"bytes":len(b),"sha256":sha(b)}}}
                     for n,b in inputs.items()}
            events={"built":[],"reused":[]}
            total=0
            for r in ordered:
                wanted=recipe_key(r,entries)
                if wanted in index:
                    out=self.cached(index[wanted],r.name,wanted)
                    events["reused"].append(r.name)
                else:
                    args=MappingProxyType({n:MappingProxyType(produced[n]) for n in sorted(r.deps)})
                    out=r.compile(args)
                    events["built"].append(r.name)
                members=manifest(out)
                total+=sum(x["bytes"] for x in members.values())
                require(total<=MAX_GENERATION,"generation exceeds bounded output quota")
                entries[r.name]={"key":wanted,"source_sha256":fingerprint(r.source),
                                 "depends_on":list(sorted(r.deps)),"files":members}
                produced[r.name]=out
            stage_entries={r.name:entries[r.name] for r in ordered}
            result={"format":FORMAT,"status":SCOPE,"media_created":False,"gates_promoted":[],
                    "targets":targets,"inputs":{k:sha(v) for k,v in sorted(inputs.items())},
                    "stages":stage_entries}
            receipt=encode(result)
            snapshot=sha(receipt)
            dest=self.generations/snapshot
            cache={**index,**{entries[r.name]["key"]:[snapshot,r.name] for r in ordered}}
            require(len(cache)<=MAX_CACHE,"cache capacity; use a fresh held store")
            if os.path.lexists(dest):
                d,r=self.generation(snapshot)
                require(r==result,"existing content ID differs")
                for n,p in stage_entries.items():
                    read_outputs(d/"stages"/n,p["files"])
                if verify is not None:
                    verify(d/"stages",r)
            else:
                temp=Path(mkdtemp(prefix=".stage-",dir=self.root))
                try:
                    (temp/"stages").mkdir(mode=0o700)
                    for n,p in sorted(stage_entries.items()):
                        path=temp/"stages"/n
                        path.mkdir(mode=0o700)
                        for f,b in sorted(produced[n].items()):
                            write(path/f,b)
                        fsync_dir(path)
                        read_outputs(path,p["files"])
                    write(temp/"MANIFEST.json",receipt)
                    if verify is not None:
                        verify(temp/"stages",result)
                    fsync_dir(temp/"stages")
                    fsync_dir(temp)
                    fresh(dest)
                    temp.rename(dest)
                    fsync_dir(self.generations)
                finally:
                    if temp.exists():
                        shutil.rmtree(temp)
            # Cache index and active generation are one atomic commit point.
            # A crash before replace leaves an unreachable verified generation,
            # never a partly replaced current snapshot.
            if former!=snapshot:
                temp=None
                try:
                    with NamedTemporaryFile(prefix=".current-",dir=self.root,delete=False) as file:
                        temp=Path(file.name)
                        file.write(encode({"format":FORMAT,"current":snapshot,"cache":cache}))
                        file.flush()
                        os.fsync(file.fileno())
                    os.replace(temp,self.pointer)
                    try:
                        fsync_dir(self.root)
                    except OSError as exc:
                        # Logical commit has occurred; no false rollback claim.
                        raise OSError("held generation pointer replaced; crash durability unconfirmed") from exc
                finally:
                    if temp is not None:
                        temp.unlink(missing_ok=True)
            return {"status":SCOPE,"generation":snapshot,"previous_generation":former,
                    "transaction_changed":former!=snapshot,**events}, result
