import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import test_preflight9 as fixture
from factory_readiness import (inspect, NAMES, RECEIPT, DISABLED_NAME, DISABLED_BYTES,
                               PROPOSAL_NAMES, PROPOSAL_MANIFEST, REBUILD_INPUTS)
from preflight9 import digest


class FactoryReadiness(TestCase):
    def checked(self,b,p,*args,**kwargs):
        with patch('factory_readiness.BASELINE_SHA256',p):
            return inspect(b,p,*args,**kwargs)
    def fixture(self,d):
        p=Path(d); baseline=p/'baseline'; future=p/'proposal'
        baseline.mkdir(); future.mkdir()
        staged,manifest,proposed,joint=fixture.Preflight9().case()
        b=json.loads(manifest)
        b.update(active_configuration=False,same_revision_for_admitted_components_only=True,
                 city_complete=False,address_ready=False,primary_graph_rebuilt=True)
        raw=json.dumps(b).encode(); (baseline/RECEIPT).write_bytes(raw)
        pin=digest(raw)
        for key,value in staged.items():
            (baseline/NAMES[key]).write_bytes(value)
        for key,value in proposed.items():
            (future/PROPOSAL_NAMES[key]).write_bytes(value)
        future_raw=json.dumps(dict(joint,base_manifest_sha256=pin)).encode()
        (future/PROPOSAL_MANIFEST).write_bytes(future_raw)
        zone=p/DISABLED_NAME; zone.write_bytes(DISABLED_BYTES)
        return baseline,pin,future,digest(future_raw),zone

    def test_detached_actual_review_branch_not_activation(self):
        with TemporaryDirectory() as d:
            b,p,f,q,z=self.fixture(d)
            r=self.checked(b,p,disabled=z)
            self.assertEqual(r['resources_preserved'],9)
            self.assertFalse(r['two_clean_rebuilds_replayed'])
            self.assertEqual(r['blockers']['S8'],'NO_VERIFIED_ADDRESS_ROWS')
            r=self.checked(b,p,disabled=z,proposal=f,proposal_pin=q)
            self.assertTrue(r['baseline']['structural_candidate'])
            self.assertFalse(r['write_or_activation_permitted'])
            self.assertFalse(r['native_accepted'])
            self.assertEqual(r['blockers']['S8'],'PENDING_NATIVE_HOUSE_SELECTION')

    def test_activation_and_wrong_bytes_blocked(self):
        with TemporaryDirectory() as d:
            b,p,f,q,z=self.fixture(d)
            with self.assertRaisesRegex(ValueError,'unknown verified baseline'):
                inspect(b,p)
            active=z.with_name('ZONE.CFG');active.write_bytes(DISABLED_BYTES)
            with self.assertRaisesRegex(ValueError,'disabled marker'):
                self.checked(b,p,disabled=active)
            z.write_bytes(b'khk = DB 1')
            with self.assertRaisesRegex(ValueError,'disabled marker'):
                self.checked(b,p,disabled=z)
            with self.assertRaisesRegex(ValueError,'separate independent pin'):
                self.checked(b,p,proposal=f)
            with self.assertRaisesRegex(ValueError,'review pin'):
                self.checked(b,p,proposal=f,proposal_pin='0'*64)
            (b/'ZONE.CFG').write_bytes(DISABLED_BYTES)
            with self.assertRaisesRegex(ValueError,'folder inventory'):
                self.checked(b,p)

    def test_only_replay_validated_after_matching_receipt(self):
        with TemporaryDirectory() as d:
            b,p,_,_,_=self.fixture(d)
            args=dict.fromkeys(REBUILD_INPUTS,b)
            with patch('factory_readiness.recompile_verify') as replay:
                replay.return_value=json.loads((b/RECEIPT).read_bytes())
                r=self.checked(b,p,rebuild_inputs=args)
                replay.assert_called_once()
                self.assertTrue(r['two_clean_rebuilds_replayed'])
                replay.return_value={}
                with self.assertRaisesRegex(ValueError,'receipt differs'):
                    self.checked(b,p,rebuild_inputs=args)
