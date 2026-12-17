from copy import deepcopy
import json
import os
from pathlib import Path
import unittest

from author_profile import GEO_FILE, author_receipt
from upper_group import UpperGroup, digest, plan_upper_groups, verify_receipt

A,B,C=(UpperGroup(c,"synthetic control",str(i)*64) for i,c in enumerate("ABC",1))
REV="a"*64
CTRL="b"*64


def planned(groups,parents):
    return plan_upper_groups(revision_sha256=REV,h7_control_sha256=CTRL,ordered_groups=groups,
                             stt_parent_keys=parents)


class H8Tests(unittest.TestCase):
    def test_insertion_deletion_and_reorder(self):
        for groups,parents,want in (
            ((A,C),("A","C","C"),[0,1,1]),
            ((A,B,C),("A","B","C","C"),[0,1,2,2]),
            ((B,C),("B","C","C"),[0,1,1]),
            ((C,A,B),("C","C","A","B"),[0,0,1,2]),
        ):
            receipt,pin=planned(groups,parents)
            self.assertEqual(receipt["lab_ordinals"],want)
            self.assertEqual(verify_receipt(receipt,expected_digest=pin,expected_revision=REV,
                                            expected_control=CTRL),tuple(want))
            self.assertIsNone(receipt["stt_plus_60_native"])
        for groups,parents in (
            ((A,B),("B","A")), ((A,B),("A",)), ((A,A),("A",)), ((A,),("B",)), ((A,C),("A",True))
        ):
            with self.assertRaises(ValueError):
                planned(groups,parents)

    def test_changed_receipt_and_rehashed_shape_invalid(self):
        receipt,pin=planned((A,),("A","A"))
        for key,value in (
            ("lab_ordinals",[False,False]),("lab_ordinals",[0,1]),("stt_plus_60_native",0),
            ("unreviewed_metadata",1),("stt_parent_keys",["A","Z"])
        ):
            bad=deepcopy(receipt)
            bad[key]=value
            for alleged in (pin,digest(bad)):
                with self.assertRaises(ValueError):
                    verify_receipt(bad,expected_digest=alleged,expected_revision=REV,expected_control=CTRL)
        with self.assertRaises(ValueError):
            verify_receipt(receipt,expected_digest=pin,expected_revision=REV,expected_control="c"*64)

    @unittest.skipUnless(os.getenv("H8_INPUT") and os.getenv("H8_H7"),"requires pinned H6 and H7 packages")
    def test_pinned_h7_author_receipts(self):
        here=Path(__file__).parent
        prior=Path(os.environ["H8_INPUT"])
        lab=Path(os.environ["H8_H7"])
        geo=GEO_FILE.read_bytes()
        for p,stem in (("kharkiv","KHARKIV"),("greater","KHARKIV-PISOCHYN")):
            a=(prior/f"H6-{stem}.NON_DRIVABLE.zip").read_bytes()
            b=(lab/f"H7-{stem}.NON_DRIVABLE.zip").read_bytes()
            result=author_receipt(p,a,b,geo)
            self.assertEqual(result,json.loads((here/f"{stem}.H8-AUTHOR-RECEIPT.json").read_bytes()))
            self.assertIsNone(result["stt_plus_60_native"])
            self.assertEqual(len(result["h7_control_receipts"]),1 if p=="kharkiv" else 2)
            with self.assertRaises(ValueError):
                author_receipt("greater" if p=="kharkiv" else "kharkiv",a,b,geo)
            with self.assertRaises(ValueError):
                author_receipt(p,a,b,geo+b" ")
            with self.assertRaises(ValueError):
                author_receipt(p,a,b[:-1]+bytes((b[-1]^1,)),geo)


if __name__=="__main__":
    unittest.main()
