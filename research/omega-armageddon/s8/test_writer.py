import struct
import unittest
from test_contract import fixture
from writer import transplant_same_edge_domain

REV = (b"synthetic RD revision",b"synthetic IOF revision")

def restore(*args):
    return transplant_same_edge_domain(*args, source_revision=REV, target_revision=REV)


def with_trailer(body):
    data=fixture(body)
    struct.pack_into("<H",data,44,4)
    data.extend(b"tail")
    return bytes(data)


class TestWriter(unittest.TestCase):
    def test_restore_with_opaque_sort_and_nonempty_trailer(self):
        rows=struct.pack("<HBIIHBII",1,0,2,0xfbee0210,0,0,1,0x80001)
        self.assertEqual(restore(with_trailer(rows),with_trailer(b""),4,4),with_trailer(rows))

    def test_reject_changed_edge_or_other_section(self):
        orig = with_trailer(struct.pack("<HBII",1,0,2,0x10000))
        for offset in (46,73,77):
            blank = bytearray(with_trailer(b""))
            blank[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError,"bytes differ"):
                restore(orig,blank,4,4)

    def test_reject_nonempty_target_or_invalid_ordinal(self):
        orig=with_trailer(struct.pack("<HBII",1,0,2,0x10000))
        blank=with_trailer(b"")
        for args in [(orig,orig,4,4),(orig,blank,2,4),(blank,blank,4,4)]:
            with self.subTest(), self.assertRaises(ValueError):
                restore(*args)

    def test_reject_incompatible_domain_revision(self):
        orig=with_trailer(struct.pack("<HBII",1,0,2,0x10000))
        blank=with_trailer(b"")
        for revision in ((REV[0],b"different IOF"),(b"different RD",REV[1]),(b"",REV[1])):
            with self.subTest(revision=revision), self.assertRaisesRegex(ValueError,"RD/IOF"):
                transplant_same_edge_domain(orig,blank,4,4,source_revision=REV,target_revision=revision)
