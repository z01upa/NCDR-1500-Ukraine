"""LAB transaction tests, including real subprocesses and real OS write failure."""
import errno
import hashlib
import multiprocessing as mp
import os
from pathlib import Path
import resource
import signal
import sys
import tempfile
import unittest

sys.path.append(str(Path(os.environ["OMEGA019_BASE18"])/
    "research/omega-native-open-blocker-001/omega_absolute_018/integration"))
from lab_build_018 import Recipe, encode, write
from store_019 import JOURNAL, OWNER, Store019

CTX=mp.get_context("fork")


def recipes():
    return [Recipe("geometry",("roads",),{"g.py":b"graph"},lambda v:{"typed.json":v["roads"]["INPUT.json"]}),
            Recipe("labels",("names",),{"n.py":b"names"},lambda v:{"names.json":v["names"]["INPUT.json"]}),
            Recipe("factory",("geometry","labels"),{"m.py":b"close"},
                   lambda v:{"map.json":v["geometry"]["typed.json"]+v["labels"]["names.json"]})]


def make(root, road=b"road-0",name=b"label-0",**opts):
    return Store019(root,create=True).build(recipes(),{"roads":road,"names":name},["factory"],
                                           verify=lambda path,m: None, **opts)[0]


def snap(root):
    with Store019(root).view() as (h,p,r):
        return h,p,r


def worker(root, value, phase="", queue=None, barrier=None):
    if barrier:
        barrier.wait(timeout=10)
    if phase=="os-write-limit":
        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE,(180,180))
    def fault(p):
        if p==phase:
            os.kill(os.getpid(),signal.SIGKILL)
    try:
        receipt=make(root,value,fault=fault)
    except BaseException as x:
        if queue:
            queue.put((type(x).__name__,getattr(x,"errno",None)))
            return
        raise
    if queue:
        queue.put(receipt["generation"])


def files(p):
    return {x.relative_to(p).as_posix():hashlib.sha256(x.read_bytes()).hexdigest()
            for x in p.rglob("*") if x.is_file()}


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.folder=tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.parent=Path(self.folder.name)
        self.root=self.parent/"factory.NON_DRIVABLE"

    def run_workers(self,values, phases=None, barrier=False, root=None):
        q=CTX.Queue()
        self.addCleanup(q.close)
        bar=CTX.Barrier(len(values)) if barrier else None
        children=[CTX.Process(target=worker,args=(root or self.root,value,
                    (phases or [""]*len(values))[i],q,bar)) for i,value in enumerate(values)]
        for p in children: p.start()
        for p in children:
            p.join(15)
            if p.is_alive(): p.kill(); p.join()
        expected=sum(p.exitcode==0 for p in children)
        data=[q.get(timeout=5) for _ in range(expected)]
        return [p.exitcode for p in children],data

    def test_fresh_parallel_identical(self):
        rc,vals=self.run_workers([b"first",b"first"],barrier=True)
        self.assertEqual(rc,[0,0]); self.assertEqual(len(set(vals)),1)
        self.assertEqual(snap(self.root)[0],vals[0])
        self.assertEqual(len(list((self.root/"generations").iterdir())),1)

    def test_existing_parallel_different_inputs(self):
        old=make(self.root)["generation"]
        rc,vals=self.run_workers([b"one",b"two"],barrier=True)
        self.assertEqual(rc,[0,0]); self.assertEqual(len(set(vals)),2)
        self.assertIn(snap(self.root)[0], vals)
        for h in (*vals,old):
            with Store019(self.root).view(h): pass

    def test_real_enforced_file_write_error_keeps_active(self):
        old=make(self.root)["generation"]
        before=files(self.root)
        rc,vals=self.run_workers([b"large"*100],["os-write-limit"])
        self.assertEqual(rc,[0]); self.assertEqual(vals,[("OSError",errno.EFBIG)])
        self.assertEqual(snap(self.root)[0],old); self.assertEqual(files(self.root),before)

    def test_preflight_space_rejected(self):
        old=make(self.root)["generation"]
        before=files(self.root)
        with self.assertRaises(OSError) as error:
            make(self.root,b"new",reserve=(1<<62))
        self.assertEqual(error.exception.errno,errno.ENOSPC)
        self.assertEqual(snap(self.root)[0],old); self.assertEqual(files(self.root),before)

    def test_injected_disk_full_keeps_active(self):
        old=make(self.root)["generation"]
        def inject(p):
            if p=="before-member-write":
                raise OSError(errno.ENOSPC,"controlled allocation failure")
        with self.assertRaises(OSError) as error:
            make(self.root,b"new",fault=inject)
        self.assertEqual(error.exception.errno,errno.ENOSPC)
        self.assertEqual(snap(self.root)[0],old)

    def test_sigkill_mid_write_owned_recovery(self):
        old=make(self.root)["generation"]
        rc,_=self.run_workers([b"new"],["before-member-write"])
        self.assertEqual(rc,[-signal.SIGKILL]); self.assertEqual(snap(self.root)[0],old)
        s=Store019(self.root)
        foreign=s.staging/"foreign"; foreign.mkdir()
        (foreign/"human.txt").write_text("leave this")
        dry=s.recover_staging()
        self.assertEqual(len(dry["owned"]),1); self.assertEqual(dry["deleted"],[])
        self.assertEqual(dry["unchanged_unverified"],["foreign"])
        actual=s.recover_staging(apply=True)
        self.assertEqual(actual["deleted"],dry["owned"])
        self.assertTrue((foreign/"human.txt").is_file())
        new=make(self.root,b"new")
        self.assertNotEqual(old,new["generation"])

    def test_sigkill_after_generation_reuse_without_early_promotion(self):
        old=make(self.root)["generation"]
        rc,_=self.run_workers([b"new"],["after-generation-rename"])
        self.assertEqual(rc,[-signal.SIGKILL]); self.assertEqual(snap(self.root)[0],old)
        orphan=set(os.listdir(self.root/"generations"))-{old}
        self.assertEqual(len(orphan),1)
        new=make(self.root,b"new")
        self.assertTrue(new["reused_existing_snapshot"])
        self.assertEqual({snap(self.root)[0]},orphan)

    def test_failure_before_pointer(self):
        old=make(self.root)["generation"]
        def fail(p):
            if p=="before-pointer-replace": raise OSError(errno.ENOSPC,"held test")
        with self.assertRaises(OSError): make(self.root,b"new",fault=fail)
        self.assertEqual(snap(self.root)[0],old)

    def test_post_replace_error_not_claimed_rollback(self):
        old=make(self.root)["generation"]
        def fail(p):
            if p=="after-pointer-replace": raise OSError("held fault")
        with self.assertRaisesRegex(OSError,"pointer replaced"):
            make(self.root,b"new",fault=fail)
        self.assertNotEqual(snap(self.root)[0],old)

    def test_reject_existing_unowned_root(self):
        self.root.mkdir()
        ext=self.root/"unowned.txt"; ext.write_text("not a store")
        with self.assertRaises(OSError):
            Store019(self.root,create=True)
        self.assertEqual({p.name for p in self.root.iterdir()},{"unowned.txt"})

    def test_symlink_root_rejected(self):
        alien=self.parent/"alien"; alien.mkdir()
        self.root.symlink_to(alien,target_is_directory=True)
        with self.assertRaisesRegex(ValueError,"symlink"):
            Store019(self.root,create=True)
        self.assertEqual(list(alien.iterdir()),[])

    def test_noop_same_bytes_and_no_current_pointer_update(self):
        a=make(self.root); preserved=files(self.root)
        b=make(self.root)
        self.assertEqual(a["generation"],b["generation"])
        self.assertFalse(b["transaction_changed"]); self.assertEqual(b["built"],[])
        self.assertEqual(len(b["reused"]),3); self.assertEqual(files(self.root),preserved)

    def test_only_causal_local_stage_and_dependent(self):
        old=make(self.root)["generation"]
        v=make(self.root,name=b"renamed")
        self.assertEqual(v["previous_generation"],old)
        self.assertEqual(v["built"],["labels","factory"])
        self.assertEqual(v["reused"],["geometry"])

    def test_clean_independent_generation_bytes_ignore_store_nonce(self):
        a=make(self.root)["generation"]
        other=self.parent/"other.NON_DRIVABLE"
        b=make(other)["generation"]
        self.assertEqual(a,b)
        self.assertNotEqual((self.root/OWNER).read_bytes(),(other/OWNER).read_bytes())
        self.assertEqual(files(self.root/"generations"/a),files(other/"generations"/b))

    def test_corrupt_active_refused_even_on_total_cache_miss(self):
        make(self.root); _,p,_=snap(self.root)
        f=p/"stages/factory/map.json"; f.write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError,"cached file content"):
            make(self.root,b"new",b"new name")

    def test_changed_cache_pointer_refused(self):
        old=make(self.root)["generation"]
        s=Store019(self.root)
        _,actual=s.state()
        key=next(k for k,v in actual.items() if v[1]=="geometry")
        actual[key]=[old,"labels"]
        s.publish_pointer(old,actual)
        with self.assertRaisesRegex(ValueError,"cache.*disagreement"):
            make(self.root)

    def test_prune_current_and_invalid_path_are_never_deletable(self):
        old=make(self.root)["generation"]
        with self.assertRaisesRegex(ValueError,"current"):
            Store019(self.root).prune(old,apply=True)
        with self.assertRaisesRegex(ValueError,"invalid generation"):
            Store019(self.root).prune("../owner",apply=True)
        self.assertEqual(snap(self.root)[0],old)

    def test_verified_inactive_prune_dry_then_apply(self):
        old=make(self.root)["generation"]; new=make(self.root,b"other")["generation"]
        s=Store019(self.root); prior=files(self.root)
        self.assertFalse(s.prune(old)["pruned"]); self.assertEqual(files(self.root),prior)
        self.assertTrue(s.prune(old,apply=True)["pruned"])
        self.assertFalse((s.generations/old).exists())
        self.assertEqual(snap(self.root)[0],new)
        self.assertNotEqual(make(self.root)["generation"],new)

    def test_inactive_with_unexpected_child_refuses_prune(self):
        old=make(self.root)["generation"]; make(self.root,b"other")
        s=Store019(self.root)
        f=s.generations/old/"DO-NOT-DELETE.txt"; f.write_text("hand-added")
        with self.assertRaisesRegex(ValueError,"generation members"):
            s.prune(old,apply=True)
        self.assertTrue(f.is_file())

    def test_owned_nonce_without_matching_schema_does_not_remove(self):
        make(self.root); s=Store019(self.root)
        p=s.staging/"txn-abcdefgh"; p.mkdir()
        write(p/JOURNAL,encode(s.owner)); (p/"creative.txt").write_text("human")
        self.assertEqual(s.recover_staging(apply=True)["unchanged_unverified"],[p.name])
        self.assertTrue((p/"creative.txt").is_file())

    def test_installable_path_rejected_without_creation(self):
        p=self.parent/"map.iso"
        with self.assertRaisesRegex(ValueError,"NON_DRIVABLE"):
            make(p)
        self.assertFalse(p.exists())


if __name__=="__main__":
    unittest.main()
