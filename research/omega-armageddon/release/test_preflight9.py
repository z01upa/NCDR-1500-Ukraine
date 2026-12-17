import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import sys
from unittest import TestCase

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'address_factory'),str(ROOT/'release')]
from test_workflow import inputs
from preflight9 import NAMES,digest,review


class Preflight9(TestCase):
    def case(self):
        x,_=inputs()
        staged={k:x['base'].get(k,k.encode()) for k in NAMES}
        manifest=json.dumps(dict(schema='retained-road-city-lab-transaction-v3',
                                 release='NO_GO',native_accepted=False,drivable=False,
                                 outputs={NAMES[k]:digest(v) for k,v in staged.items()})).encode()
        proposed={**x['logical'],**x['donor']}
        joint=dict(base_manifest_sha256=digest(manifest),pins={k:digest(v) for k,v in proposed.items()},
                   s8=[[0,0,0,65536]],il=[[0,1,0],[0,2,3]])
        return staged,manifest,proposed,joint

    def test_baseline_and_review_without_promotion(self):
        s,m,p,j=self.case()
        raw=json.dumps(j).encode()
        self.assertFalse(review(s,m,digest(m))['structural_candidate'])
        result=review(s,m,digest(m),proposed=p,joint_manifest=raw,joint_pin=digest(raw))
        self.assertTrue(result['structural_candidate'])
        self.assertFalse(result['native_accepted'])

    def test_wrong_sibling_or_independent_rows(self):
        s,m,p,j=self.case()
        with self.assertRaisesRegex(ValueError,'exact nine'):
            review(dict(s,RL=b'wrong'),m,digest(m))
        with self.assertRaisesRegex(ValueError,'independent review'):
            review(s,m,'0'*64)
        for bad in (dict(j,base_manifest_sha256='0'*64),dict(j,s8=[[False,0,0,65536]])):
            raw=json.dumps(bad).encode()
            with self.assertRaises(ValueError):
                review(s,m,digest(m),proposed=p,joint_manifest=raw,joint_pin=digest(raw))

    def test_cli_detached_review_and_fail_closed(self):
        s,m,p,j=self.case()
        with TemporaryDirectory() as temp:
            d=Path(temp)
            base=d/'base'
            candidate=d/'candidate'
            base.mkdir()
            candidate.mkdir()
            def write(folder,files):
                for k,v in files.items():
                    (folder/k).write_bytes(v)
            write(base,{**{NAMES[k]:v for k,v in s.items()},'CITY-TRANSACTION.json':m})
            write(candidate,p)
            raw=json.dumps(j).encode()
            manifest=d/'joint.json'
            manifest.write_bytes(raw)
            command=[sys.executable,'-I','-S','-B',str(ROOT/'release'/'preflight9.py'),
                     str(base),digest(m)]
            flags=['--proposed-dir',str(candidate),'--joint-manifest',str(manifest),
                   '--joint-pin',digest(raw)]
            def run(args=()):
                return subprocess.run([*command,*args],capture_output=True,text=True)
            before=run()
            self.assertEqual(before.returncode,0,before.stderr)
            self.assertEqual(json.loads(before.stdout),review(s,m,digest(m)))
            detached=run(flags)
            self.assertEqual(detached.returncode,0,detached.stderr)
            self.assertEqual(json.loads(detached.stdout),
                             review(s,m,digest(m),proposed=p,joint_manifest=raw,joint_pin=digest(raw)))
            for args in (flags[:2],[*flags[:-1],'0'*64]):
                rejected=run(args)
                self.assertEqual((rejected.returncode,rejected.stdout),(2,''))
            extra=candidate/'extra'
            extra.touch()
            self.assertEqual(run(flags).returncode,2)
            extra.unlink()
            (candidate/'RD').unlink()
            (candidate/'RD').symlink_to(base/NAMES['RD'])
            self.assertEqual(run(flags).returncode,2)
            self.assertEqual(run().stdout,before.stdout)
