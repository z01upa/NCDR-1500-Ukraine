"""Pure read-side controls; no original payload pattern or routing expectation."""
from hashlib import sha256
import io
from pathlib import Path
import struct
import tempfile
import unittest

import role_plan_012 as rp
import typed_incidence_012 as m


def small_page(include_nonincident=False):
    # Synthetic coordinates and both physical ends of one ordinary road.
    local_nodes=2+int(include_nonincident)
    coords=(struct.pack("<Hii",local_nodes-1,101,202)+
            struct.pack("<Hh",1,0)*(local_nodes-1))
    # Physical heads are degree one. Second head advertises endpoint side 1.
    arms=bytes((1,0))+bytes(8)+bytes((17,0))+bytes(8)
    if include_nonincident:
        arms+=bytes((1,0))+bytes(8)
    body=(coords,b"",b"",b"",arms,m.EDGE.pack(0x0300,0,0,1,1,0,1,25),
          b"",b"",b"",b"",b"")
    header=[]
    end=46
    for raw,n in zip(body,(local_nodes,0,0,0,local_nodes,1,0,0,0,0,0),strict=True):
        header.extend((end,n))
        end+=len(raw)
    return m.SECTION.pack(*header,0)+b"".join(body)


class TypedRoles(unittest.TestCase):
    def test_read_exact_head_order(self):
        p=m.parse_page(small_page())
        self.assertFalse(p.issues)
        self.assertEqual(p.heads,{0:((0,0,"exact"),),1:((0,1,"exact"),)})
        self.assertEqual(p.good,[1,1])
        self.assertEqual(p.blocked,set())

    def test_duplicate_advertisement_is_not_geometry_repair(self):
        p=m.parse_page(small_page(True))
        self.assertEqual(p.issues,[(2,0,0,0,"different_local_head")])
        self.assertEqual(p.good,[1,1])
        self.assertEqual(p.blocked,{0,1,2})
        info=m.parcel_record(2,p)
        self.assertEqual(info["in_range_controls"]["in_range_exact_canonical_advertisement_also_present"],1)
        self.assertEqual(info["in_range_controls"]["in_range_opposite_side_would_match"],0)

    def test_physical_role_lookup_matches_source_exact(self):
        with tempfile.TemporaryDirectory() as work:
            f=Path(work)/"clean.NON_DRIVABLE.roles"
            data=io.BytesIO()
            h="12"*32
            data.write(m.PLAN_MAGIC+bytes.fromhex(h))
            m.materialize_plan_segment(0,m.parse_page(small_page()),data)
            b=data.getvalue()
            f.write_bytes(b)
            match=rp.lookup(f,h,sha256(b).hexdigest(),0,1)
            self.assertEqual(match["canonical_physical_roles"],[{"slot":0,"edge":0,"side":1}])
            with self.assertRaisesRegex(ValueError,"different exact MP0"):
                rp.lookup(f,"23"*32,sha256(b).hexdigest(),0,1)

    def test_held_head_roles_never_compacted(self):
        with tempfile.TemporaryDirectory() as work:
            f=Path(work)/"held.NON_DRIVABLE.roles"
            data=io.BytesIO()
            h="12"*32
            data.write(m.PLAN_MAGIC+bytes.fromhex(h))
            m.materialize_plan_segment(0,m.parse_page(small_page(True)),data)
            b=data.getvalue()
            f.write_bytes(b)
            for head in (0,1,2):
                self.assertIsNone(rp.lookup(f,h,sha256(b).hexdigest(),0,head)["canonical_physical_roles"])
            with self.assertRaisesRegex(ValueError,"supplied receipt"):
                rp.lookup(f,h,"00"*32,0,1)

    def test_failed_publish_does_not_replace_existing_directory(self):
        with tempfile.TemporaryDirectory() as work:
            h=Path(work)
            incoming=h/"new"
            target=h/"already.NON_DRIVABLE"
            incoming.mkdir()
            target.mkdir()
            (target/"sentinel").write_bytes(b"untouched")
            with self.assertRaises(OSError):
                m.publish_stage(incoming,target)
            self.assertEqual((target/"sentinel").read_bytes(),b"untouched")

    def test_not_a_service_disc_reader(self):
        self.assertEqual(m.parse_sources(["7186=sample.iso"])[0][0],"7186")
        with self.assertRaisesRegex(ValueError,"regional"):
            m.parse_sources(["7190=service.iso"])


if __name__ == "__main__":
    unittest.main()

