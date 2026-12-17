import json
from pathlib import Path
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
