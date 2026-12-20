"""Focused transaction/storage invariants; actual map CLI tested separately."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lab_build_018 import Recipe, Store, encode, parse, plan, read

END="out.json"


def rec(name,deps,fn=None,source=b"recipe 1"):
    return Recipe(name,tuple(deps),{name+".py":source},fn or
                  (lambda values: {END:encode({k:{p:v.decode() for p,v in m.items()} for k,m in values.items()})}))


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.dir=self.root/"build.NON_DRIVABLE"
        self.store=Store(self.dir)
        self.inputs={"source":b"1"}
        self.recipes=[rec("first",("source",)),rec("final",("first",))]
        self.targets=["final"]

    def build(self,inputs=None,recipes=None,verify=None):
        return self.store.build(self.recipes if recipes is None else recipes,
                                self.inputs if inputs is None else inputs,self.targets,verify=verify)

    def state(self): return read(self.dir/"CURRENT.json")

    def test_basic_detached_instances_reuse_exact_keys(self):
        a,receipt=self.build()
        b,other=Store(self.dir,create=False).build(list(reversed(self.recipes)),self.inputs,self.targets)
        self.assertEqual((a["built"],b["built"],b["reused"]),(["first","final"],[],["first","final"]))
        self.assertEqual(a["generation"],b["generation"])
        self.assertEqual(receipt,other)

    def test_actual_recipe_source_digest_changes_own_and_dependent_keys(self):
        a,_=self.build()
        b,_=self.build(recipes=[rec("first",("source",),source=b"new source bytes"),self.recipes[1]])
        self.assertNotEqual(a["generation"],b["generation"])
        self.assertEqual(b["built"],["first","final"])
        back,_=self.build()
        self.assertEqual(back["generation"],a["generation"])
        self.assertEqual(back["built"],[])

    def test_leaf_source_change_reuses_only_parent(self):
        self.build()
        m,_=self.build(recipes=[self.recipes[0],rec("final",("first",),source=b"new leaf")])
        self.assertEqual(m["reused"],["first"])
        self.assertEqual(m["built"],["final"])

    def test_compiler_failure_after_prior_success_has_no_transaction(self):
        m,_=self.build()
        before=self.state()
        def fail(_): raise ValueError("compile stopped")
        with self.assertRaisesRegex(ValueError,"compile stopped"):
            self.build({"source":b"new"},[self.recipes[0],rec("final",("first",),fail)])
        self.assertEqual(self.state(),before)
        self.assertEqual(self.store.current()[0],m["generation"])
        self.assertEqual(len(list((self.dir/"generations").iterdir())),1)

    def test_independent_verifier_failure_rejects_prepared_snapshot(self):
        m,_=self.build()
        before=self.state()
        def reject(root,_):
            self.assertTrue((root/"final"/END).is_file())
            raise ValueError("readback rejected")
        with self.assertRaisesRegex(ValueError,"readback rejected"):
            self.build({"source":b"new"},verify=reject)
        self.assertEqual(self.state(),before)
        self.assertEqual(self.store.current()[0],m["generation"])
        self.assertFalse(list(self.dir.glob(".stage-*")))

    def test_active_tampering_blocks_all_miss_transaction(self):
        _,prior=self.build()
        snapshot=self.store.current()[1]
        before=self.state()
        (snapshot/"stages/first/out.json").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"cached file content changed"):
            self.build({"source":b"totally new"})
        self.assertEqual(self.state(),before)
        self.assertEqual(len(list((self.dir/"generations").iterdir())),1)

    def test_inactive_cache_tampering_cannot_be_reused(self):
        self.build()
        a=self.store.current()[1]
        self.build({"source":b"new"})
        before=self.state()
        (a/"stages/final/out.json").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"cached file content changed"):
            self.build()
        self.assertEqual(self.state(),before)

    def test_recipe_receives_read_only_typed_parents(self):
        def fail(parents):
            parents["source"]["INPUT.json"]=b"changed"
            return {END:b"would have changed input"}
        with self.assertRaises(TypeError):
            self.build(recipes=[rec("first",("source",),fail),self.recipes[1]])
        self.assertFalse((self.dir/"CURRENT.json").exists())

    def test_forbidden_recipe_artifact_rejected_before_publication(self):
        def forbidden(_): return {"not-a-media-result.iso":b"ordinary text control"}
        with self.assertRaisesRegex(ValueError,"non-held recipe"):
            self.build(recipes=[rec("first",("source",),forbidden),self.recipes[1]])
        self.assertFalse((self.dir/"CURRENT.json").exists())

    def test_cycle_and_missing_dependency_fail_before_store(self):
        for recipes,why in (([rec("first",("source","final")),self.recipes[1]],"cyclic"),
                            ([rec("first",("source","absent")),self.recipes[1]],"unknown dependency")):
            with self.subTest(why=why),self.assertRaisesRegex(ValueError,why):
                plan(recipes,self.inputs,self.targets)

    def test_unreferenced_input_cannot_accidentally_be_ignored(self):
        with self.assertRaisesRegex(ValueError,"unconsumed input"):
            self.build({"source":b"1","unknown":b"2"})

    def test_writers_serialize_one_complete_current_generation(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            tasks=[pool.submit(Store(self.dir).build,self.recipes,{"source":x},self.targets)
                   for x in (b"first",b"second")]
            results=[f.result(timeout=8)[0] for f in tasks]
        current,d,r=self.store.current()
        self.assertIn(current,{a["generation"] for a in results})
        index=parse(self.state())["cache"]
        self.assertEqual(len(index),4)
        self.assertEqual(len(list((self.dir/"generations").iterdir())),2)
        self.assertFalse(list(self.dir.glob(".current-*")))

    def test_verify_open_does_not_create_missing_store(self):
        p=self.root/"absent.NON_DRIVABLE"
        with self.assertRaises(ValueError):
            Store(p,create=False)
        self.assertFalse(p.exists())


if __name__=="__main__":
    unittest.main()
