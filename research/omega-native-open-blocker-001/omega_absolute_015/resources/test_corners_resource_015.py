from pathlib import Path
import tempfile
from struct import pack, unpack_from
import unittest

import corners_resource_015 as m


class ExperimentalResourceTests(unittest.TestCase):
    def setUp(self):
        self.common = m.prefix("a"*64,"b"*64)

    def test_distinct_disabled_identity(self):
        self.assertEqual(84,len(self.common))
        self.assertEqual(self.common[:16].split(bytes(1),1)[0],b"NON-DRIVABLE")
        self.assertIn(b"NO-OEM-VERSION",self.common[64:80])
        self.assertNotEqual(self.common,m.prefix("a"*64,"c"*64))
        self.assertNotEqual(self.common,m.prefix("d"*64,"b"*64))

    def test_missing_lineage_refused(self):
        with self.assertRaisesRegex(ValueError,"graph evidence"):
            m.prefix("a"*63,"b"*64)

    def test_rd_typ_declare_total_extent(self):
        for role,t in ((m.RD,4),(m.TYP,1)):
            data=m.logical(self.common,role,4,b"demo")
            self.assertEqual(unpack_from("<HII",data,84),(t,4,98))
            self.assertEqual(data[94:],b"demo")

    def test_iof_il_declare_body_extent(self):
        for role,t in ((m.IOF,21),(m.IL,20)):
            data=m.logical(self.common,role,4,b"demo")
            self.assertEqual(unpack_from("<HII",data,84),(t,4,4))
            self.assertEqual(data[:84],self.common)

    def test_zero_or_empty_data_refused(self):
        for n,b in ((0,b"demo"),(9,b""),(65536,b"x"),(-1,b"x")):
            with self.subTest(n=n),self.assertRaisesRegex(ValueError,"header scope"):
                m.logical(self.common,m.IL,n,b)

    def test_fixed_slots_are_not_silent_truncations(self):
        self.assertEqual(m.fixed("x"*36,36),b"x"*36)
        self.assertEqual(m.fixed("Y",3),b"Y"+bytes(2))
        with self.assertRaisesRegex(ValueError,"fixed slot"):
            m.fixed("x"*37,36)
        with self.assertRaisesRegex(ValueError,"fixed slot"):
            m.fixed("x"+chr(0),36)

    def test_common_text_slots_need_a_terminator(self):
        self.assertEqual(m.wrap("OK",4),b"OK"+bytes(2))
        with self.assertRaisesRegex(ValueError,"terminator"):
            m.wrap("FOUR",4)

    def test_ordered_owners_and_shared_type_tokens(self):
        doc={"roads":[{"rd":0,"stem":"A","suffix":"WAY"},
                      {"rd":1,"stem":"B","suffix":"WAY"},
                      {"rd":2,"stem":"C","suffix":"ROUTE"}]}
        self.assertEqual(m.legal_labels(doc),["WAY","ROUTE"])
        doc["roads"][1]["rd"]=0
        with self.assertRaisesRegex(ValueError,"ordered"):
            m.legal_labels(doc)

    def test_physical_role_split(self):
        data={r:r.encode() for r in m.ROLES}
        p=m.physical(data,lambda z:b"zip"+z)
        self.assertEqual(p[m.RD],b"RD")
        self.assertEqual(p[m.IOF],b"zipIOF")
        self.assertEqual(p[m.IL],b"zipIL")
        self.assertEqual(p[m.TYP],b"zipTYP")

    def test_absolute_xy_only(self):
        head=pack("<3H",46,1,56)+bytes(40)
        self.assertEqual(m.coords(head+pack("<Hii",0,-4,229)),((-4,229),))
        with self.assertRaisesRegex(ValueError,"absolute"):
            m.coords(head+pack("<Hii",1,-4,229))

    def test_wrong_scope_and_stale_output_refused(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t)
            with self.assertRaisesRegex(ValueError,"fresh"):
                m.save(d/"live.IOF", {"fake":b"bytes"}, b"receipt")
            out=d/("next"+m.SUFFIX)
            m.save(out,{"tiny":b"test"},b"receipt")
            self.assertEqual((out/"tiny").read_bytes(),b"test")
            with self.assertRaisesRegex(ValueError,"fresh"):
                m.save(out,{"tiny":b"overwrite"},b"changed")
            self.assertEqual((out/"tiny").read_bytes(),b"test")


if __name__=="__main__":
    unittest.main()

