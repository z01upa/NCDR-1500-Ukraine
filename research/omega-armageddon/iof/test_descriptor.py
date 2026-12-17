from hashlib import sha256
from struct import pack_into
from unittest import TestCase
from descriptor import ExplicitOwner, ImplicitOwner, pinned_owner


class DescriptorTest(TestCase):
    def args(self, ptr, word):
        rd, io = bytearray(154), bytearray(100)
        pack_into('<I', rd, 86, 1)
        pack_into('<HII', io, 84, 21, 1, 6)
        pack_into('<IH', io, 94, ptr, word)
        return rd, io

    def check(self, ptr, word, owner=0):
        rd, io = self.args(ptr, word)
        return pinned_owner(rd, io, owner, rd_sha256=sha256(rd).hexdigest(),
                            io_sha256=sha256(io).hexdigest())

    def test_distinct_storage_modes(self):
        self.assertEqual(self.check(94,24), ExplicitOwner(0,94,24))
        for word in (0x8000, 0x8001, 0x8002):
            actual = self.check(0,word)
            self.assertEqual(actual, ImplicitOwner(0,word))
            self.assertFalse(hasattr(actual,'represented_rows'))

    def test_no_crossed_modes_or_bool_owner(self):
        for ptr,word,owner in ((93,2,0),(94,0x8002,0),(0,2,0),(94,1,0),(94,2,True)):
            with self.subTest(ptr=ptr,word=word,owner=owner), self.assertRaises(ValueError):
                self.check(ptr,word,owner)

    def test_mixed_revision(self):
        rd,io = self.args(94,2)
        pin = sha256(io).hexdigest()
        io[-1] ^= 1
        with self.assertRaisesRegex(ValueError,'revision'):
            pinned_owner(rd,io,0,rd_sha256=sha256(rd).hexdigest(),io_sha256=pin)
