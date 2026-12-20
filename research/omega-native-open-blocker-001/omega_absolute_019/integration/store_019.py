"""OMEGA019 owned laboratory generations on a single local POSIX filesystem.

Reuse the frozen OMEGA018 DAG and content-verification primitives. This store
has explicit lifecycle ownership, capacity checks and a narrower recovery
path; it does not adopt or remove content in an OMEGA018 store.
"""
from contextlib import contextmanager
import ctypes
import errno
import os
from pathlib import Path
import re
import secrets
import shutil
from tempfile import mkdtemp, NamedTemporaryFile
from types import MappingProxyType

from lab_build_018 import (Store, FORMAT, SCOPE, MAX_CACHE, MAX_GENERATION, HASH,
                           INPUT_NAME, checkdir, encode, fingerprint, fsync_dir, manifest,
                           parse, payload, plan, read, read_outputs, recipe_key, require, sha, write)

STORE_SCHEMA = "omega019-map-factory-v1.0-lab-store"
OWNER = "LAB-OWNER-019.json"
JOURNAL = "LAB-TRANSACTION-019.json"
STAGE = re.compile(r"txn-[a-z0-9_]{8}\Z")
TOKEN = re.compile(r"[0-9a-f]{32}\Z")
DEFAULT_RESERVE = 1 << 20


def exists(p):
    return os.path.lexists(p)


def identity(path):
    document = parse(read(path, 512))
    require(type(document) is dict and set(document) == {"store", "nonce"} and
            document["store"] == STORE_SCHEMA and type(document["nonce"]) is str and
            TOKEN.fullmatch(document["nonce"]), "not an owned OMEGA 019 store")
    return document


def install_fresh(source, target):
    """Like rename, but never replace even an empty pre-existing directory."""
    try:
        rename = ctypes.CDLL(None,use_errno=True).renameat2
    except AttributeError as exc:
        raise OSError("atomic Linux renameat2(RENAME_NOREPLACE) required") from exc
    rename.argtypes=(ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint)
    rename.restype=ctypes.c_int
    if rename(-100,os.fsencode(source),-100,os.fsencode(target),1)!=0:
        err=ctypes.get_errno()
        raise OSError(err,os.strerror(err))


def fault_none(_phase):
    pass


class Store019(Store):
    def __init__(self, root, *, create=False):
        root = Path(root).absolute()
        require(root.name.endswith(".NON_DRIVABLE"), "store must end in .NON_DRIVABLE")
        checkdir(root.parent)
        require(all(not p.is_symlink() for p in (root, *root.parents)), "symlink store ancestry")
        root=root.resolve(strict=False)
        if create and not exists(root):
            temp=Path(mkdtemp(prefix=".lab-019-init-",dir=root.parent))
            try:
                (temp/"generations").mkdir(mode=0o700)
                (temp/"staging").mkdir(mode=0o700)
                (temp/"LOCK").touch(mode=0o600, exist_ok=False)
                write(temp/OWNER, encode({"store": STORE_SCHEMA, "nonce": secrets.token_hex(16)}))
                fsync_dir(temp)
                try:
                    install_fresh(temp,root)
                except FileExistsError:
                    pass  # Second cooperative creator uses the first complete owner.
                else:
                    fsync_dir(root.parent)
            finally:
                if exists(temp):
                    shutil.rmtree(temp)
        self.owner = identity(root/OWNER)
        super().__init__(root, create=False)
        self.staging = self.root/"staging"
        checkdir(self.staging)

    def checked(self, generation):
        p, report = self.generation(generation)
        require(report["store_version"] == STORE_SCHEMA, "generation does not belong to OMEGA 019 format")
        for n, stage in report["stages"].items():
            read_outputs(p/"stages"/n, stage["files"])
        return p, report

    @contextmanager
    def view(self, generation=None):
        with self.locked(False):
            active,_ = self.state()
            key = generation if generation is not None else active
            require(key is not None, "no held generation committed")
            yield key, *self.checked(key)

    def publish_pointer(self, key, cache, *, fault=fault_none):
        data=encode({"format":FORMAT, "current":key, "cache":cache})
        temp = None
        committed = False
        try:
            fd=NamedTemporaryFile(prefix=".current-", dir=self.root, delete=False)
            with fd as f:
                temp=Path(f.name)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            fault("before-pointer-replace")
            os.replace(temp, self.pointer)
            committed=True
            fault("after-pointer-replace")
            fsync_dir(self.root)
        except OSError as exc:
            if committed:
                raise OSError("active pointer replaced; power-loss durability unconfirmed") from exc
            raise
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)

    def capacity(self, members, receipt, cache, reserve):
        require(type(reserve) is int and 0<=reserve<1<<63, "invalid free-space reserve")
        s=os.statvfs(self.root)
        block = s.f_frsize or s.f_bsize
        require(block>0, "invalid filesystem block size")
        charges=[len(receipt),len(encode(cache))]+[len(raw) for fs in members.values() for raw in fs.values()]
        # Rounded per-file allocations, plus conservative small-directory/journal allowance.
        estimate=sum((n+block-1)//block*block for n in charges) + (len(members)+8)*block
        if s.f_bavail*block < estimate+reserve:
            raise OSError(errno.ENOSPC, "free-space preflight rejected held generation")

    def build(self, recipes, inputs, targets, *, verify, reserve=DEFAULT_RESERVE, fault=fault_none):
        ordered,targets=plan(recipes,inputs,targets)
        with self.locked(True):
            old,index=self.state()
            verified=set()
            if old is not None:
                self.checked(old)
                verified.add(old)
            produced={n:{"INPUT.json":b} for n,b in inputs.items()}
            pieces={n:{"key":sha(encode(["input",n,sha(b)])),
                       "files":{"INPUT.json":{"bytes":len(b),"sha256":sha(b)}}}
                    for n,b in inputs.items()}
            built=[]; reused=[]; total=0
            for r in ordered:
                key=recipe_key(r,pieces)
                if key in index:
                    reference=index[key][0]
                    if reference not in verified:
                        self.checked(reference)
                        verified.add(reference)
                    result=self.cached(index[key],r.name,key)
                    reused.append(r.name)
                else:
                    values=MappingProxyType({n:MappingProxyType(produced[n]) for n in sorted(r.deps)})
                    result=r.compile(values)
                    built.append(r.name)
                members=manifest(result)
                total+=sum(v["bytes"] for v in members.values())
                require(total<=MAX_GENERATION, "held generation exceeds output quota")
                produced[r.name]=result
                pieces[r.name]={"key":key, "source_sha256":fingerprint(r.source),
                                "depends_on":sorted(r.deps), "files":members}
            stages={r.name:pieces[r.name] for r in ordered}
            report={"format":FORMAT,"store_version":STORE_SCHEMA,"status":SCOPE,"gates_promoted":[],
                    "media_created":False,"targets":targets,"inputs":{k:sha(v) for k,v in sorted(inputs.items())},
                    "stages":stages}
            raw=encode(report)
            gen=sha(raw)
            destination=self.generations/gen
            cache={**index,**{v["key"]:[gen,k] for k,v in stages.items()}}
            require(len(cache)<=MAX_CACHE, "cache capacity; prune explicitly or use a fresh held store")
            existed=exists(destination)
            if existed:
                p,stored=self.checked(gen)
                require(stored==report, "existing generation no longer matches")
                verify(p/"stages",stored)
            else:
                members={k:produced[k] for k in stages}
                self.capacity(members,raw,cache,reserve)
                tx=Path(mkdtemp(prefix="txn-",dir=self.staging))
                try:
                    write(tx/JOURNAL,encode(self.owner))
                    fsync_dir(tx)
                    fsync_dir(self.staging)
                    target=tx/"snapshot"
                    target.mkdir(mode=0o700)
                    (target/"stages").mkdir(mode=0o700)
                    for n,item in sorted(stages.items()):
                        stage=target/"stages"/n
                        stage.mkdir(mode=0o700)
                        for f,b in sorted(members[n].items()):
                            fault("before-member-write")
                            write(stage/f,b)
                        fsync_dir(stage)
                        read_outputs(stage,item["files"])
                    write(target/"MANIFEST.json",raw)
                    verify(target/"stages",report)
                    fsync_dir(target/"stages")
                    fsync_dir(target)
                    fault("before-generation-rename")
                    os.rename(target,destination)
                    fsync_dir(self.generations)
                    fsync_dir(tx)
                    fault("after-generation-rename")
                finally:
                    shutil.rmtree(tx)
                    fsync_dir(self.staging)
            if old!=gen:
                self.publish_pointer(gen,cache,fault=fault)
            return {"generation":gen,"previous_generation":old,"transaction_changed":old!=gen,
                    "reused_existing_snapshot":existed and old!=gen,"built":built,"reused":reused,
                    "store_format":STORE_SCHEMA,"status":SCOPE},report

    def prune(self, generation, *, apply=False):
        """Only explicitly selected verified inactive generation; active is never removable."""
        with self.locked(True):
            active,index=self.state()
            require(active is not None, "no held generation committed")
            self.checked(active)
            require(generation!=active, "cannot prune current generation")
            p,_=self.checked(generation)
            new={k:v for k,v in index.items() if v[0]!=generation}
            if apply:
                if new!=index:
                    self.publish_pointer(active,new)
                require(shutil.rmtree.avoids_symlink_attacks, "platform cannot safely prune directories")
                shutil.rmtree(p)
                fsync_dir(self.generations)
            return {"candidate":generation,"current":active,"apply":apply,
                    "pruned":apply,"cache_entries_removed":len(index)-len(new),"status":SCOPE}

    def recover_staging(self, *, apply=False):
        """Interrupted staging cleanup, with exact store nonce and conservative schema."""
        def proven(tx):
            require(STAGE.fullmatch(tx.name), "unexpected transaction name")
            checkdir(tx)
            require(identity(tx/JOURNAL)==self.owner,"foreign transaction nonce")
            rest={p.name for p in tx.iterdir()}-{JOURNAL}
            require(rest<= {"snapshot"}, "unrecognized staging contents")
            if not rest:
                return
            snap=tx/"snapshot"
            checkdir(snap)
            for child in snap.iterdir():
                require(child.name in {"MANIFEST.json","stages"}, "unrecognized snapshot child")
                if child.name=="MANIFEST.json":
                    read(child)
                else:
                    checkdir(child)
                    for stage in child.iterdir():
                        require(INPUT_NAME.fullmatch(stage.name),"unrecognized recipe directory")
                        checkdir(stage)
                        for f in stage.iterdir():
                            require(payload(f.name),"unrecognized staged payload name")
                            read(f)
        with self.locked(True):
            active,_=self.state()
            if active is not None:
                self.checked(active)
            eligible=[]; refused=[]
            for tx in sorted(self.staging.iterdir()):
                try:
                    proven(tx)
                except (OSError,ValueError,TypeError,KeyError):
                    refused.append(tx.name)
                    continue
                eligible.append(tx.name)
                if apply:
                    require(shutil.rmtree.avoids_symlink_attacks, "platform cannot safely prune directories")
                    shutil.rmtree(tx)
            if apply and eligible:
                fsync_dir(self.staging)
            return {"owned":eligible,"unchanged_unverified":refused,"deleted":eligible if apply else [],
                    "current":active,"status":SCOPE}
