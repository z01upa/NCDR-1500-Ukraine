from struct import pack_into
import unittest
from audit_hierarchy_runs import compare_orders, project
from audit_stt_branches import branch


def fixture(role, stride, records):
    data=bytearray(94+len(records)*stride)
    pack_into("<HII",data,84,role,len(records),len(data))
    for idx,row in enumerate(records):
        at=94+idx*stride
        pack_into("<H" if role!=3 else "<I",data,at,idx)
        pack_into("<I" if role==3 else "<H",data,at+{3:4,12:2,13:60}[role],row)
    return data


class Controls(unittest.TestCase):
    def test_all_chains_dense(self):
        self.assertTrue(all(v["dense_order"] for k,v in project(
            fixture(13,114,[0,0,1]),fixture(12,174,[0,1,2]),
            fixture(3,178,[0,1,1,2])).items() if k!="groups"))

    def test_valid_ids_do_not_hide_reentry(self):
        out=project(fixture(13,114,[0,0,1]),fixture(12,174,[0,1,2]),
                    fixture(3,178,[0,2,1,2]))
        self.assertTrue(out["CNY"]["dense_order"])
        self.assertFalse(out["CTY"]["dense_order"])
        self.assertEqual(out["CTY"]["reentered_groups"],2)

    def test_out_of_range_reference_rejected(self):
        with self.assertRaises(ValueError):
            project(fixture(13,114,[0]),fixture(12,174,[1]),fixture(3,178,[0]))

    def test_insertion_and_inversion_distinguished(self):
        base={b"a":0,b"b":1,b"c":2}
        out=compare_orders(base,{b"c":0,b"new":1,b"a":2,b"b":3})
        self.assertEqual(out["new_target_ordinals"],[1])
        self.assertEqual(out["inversions_in_reference_ordinals"],[[2,0],[2,1]])
        with self.assertRaises(ValueError):
            compare_orders(base,{b"a":0,b"b":0,b"c":1})

    def test_sh_forward_negative_and_delay_slot_pc(self):
        self.assertEqual(branch(0x1000,0xb002),("BSR",0x1008))
        self.assertEqual(branch(0x1000,0xaffd),("BRA",0xffe))
        self.assertIsNone(branch(0x1000,0x0009))


if __name__ == "__main__":
    unittest.main()
