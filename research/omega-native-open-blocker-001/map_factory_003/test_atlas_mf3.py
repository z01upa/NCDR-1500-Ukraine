"""Synthetic byte-diff and container failure controls, not native tests."""
import struct
import unittest
import zlib

from atlas_mf3 import KEY_OFFSETS, exact_payload, slots, verify_overlay


class TestScaleOverlayGuard(unittest.TestCase):
    @staticmethod
    def pair():
        before=bytearray(406)
        after=before.copy()
        for idx,offset in enumerate(KEY_OFFSETS,1):
            struct.pack_into(">I",before,offset,idx)
            struct.pack_into(">I",after,offset,100*idx)
        return before,after

    def test_only_active_words_change(self):
        a,b=self.pair()
        result=verify_overlay(a,b,slots(b))
        self.assertEqual(len(result),24)

    def test_mutating_signature_refused(self):
        a,b=self.pair()
        b[0]=1
        with self.assertRaisesRegex(ValueError,"header"):
            verify_overlay(a,b,slots(b))

    def test_mutating_inactive_key_refused(self):
        a,b=self.pair()
        b[100+40+4*4]=1
        with self.assertRaisesRegex(ValueError,"outside-scale"):
            verify_overlay(a,b,slots(b))

    def test_tail_and_length_refused(self):
        a,b=self.pair()
        b.append(0)
        with self.assertRaisesRegex(ValueError,"file size"):
            verify_overlay(a,b,slots(b))

    def test_checks_complete_zlib(self):
        raw=b"geometry"*256
        data=zlib.compress(raw)
        self.assertEqual(exact_payload(data,len(raw)),raw)
        with self.assertRaisesRegex(ValueError,"zlib extent"):
            exact_payload(data+b"\0",len(raw))

    def test_exact_same_size_is_raw(self):
        payload=b"\x78\xdaabc"
        self.assertEqual(exact_payload(payload,len(payload)),payload)


if __name__=="__main__":
    unittest.main()
