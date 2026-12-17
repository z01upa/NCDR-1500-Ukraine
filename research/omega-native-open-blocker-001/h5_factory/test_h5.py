import hashlib
import random
from struct import pack, unpack_from
import unittest
import zlib

from asc_stt_sections import compile_sections, verify_sections
from h5_zip1 import compile_cty_labels, wrap, wrap_cty
from h5_verify import decode_zip1
from poi_sections import compile_authored_category_fields, compile_authored_pti_labels


def cty(labels):
    rows = b"".join(bytes(34) + label + bytes(144 - len(label)) for label in labels)
    return b"SIEMENS\0" + bytes(76) + pack("<HII", 3, len(labels), len(rows) + 94) + rows


class H5WriterTest(unittest.TestCase):
    def test_exact_zip1_boundaries(self):
        for n in (94, 3071, 3072, 3073, 6145, 4 * 1024 * 1024):
            with self.subTest(n=n):
                logical = (b"test" * (n // 4 + 1))[:n]
                got = wrap(logical)
                self.assertEqual(got, wrap(logical))
                self.assertEqual(decode_zip1(got)[0], logical)

    def test_equal_width_fallback(self):
        r = random.Random(8844)
        control = next(
            body for n in range(94, 600) for a in (2,3,4,5,8,9,12,16,20,24,32,64)
            if len(zlib.compress(body := bytes(r.randrange(a) for _ in range(n)), 9)) == n)
        got = wrap(control)
        self.assertNotEqual(unpack_from("<I", got, 12)[0], len(control))
        self.assertEqual(decode_zip1(got)[0], control)

    def test_reject_physical_damage(self):
        out = wrap_cty(cty((b"KHARKIV", b"PISOCHYN")))
        for i in (0, 12, len(out)-1):
            corrupt = out[:i] + bytes([out[i] ^ 1]) + out[i+1:]
            with self.subTest(i=i), self.assertRaises(ValueError):
                decode_zip1(corrupt)

    def test_cty_exact_pins(self):
        for labels in ((b"KHARKIV",), (b"KHARKIV", b"PISOCHYN")):
            logical=cty(labels)
            self.assertEqual(compile_cty_labels(labels), logical)
            self.assertEqual(decode_zip1(wrap_cty(logical))[0], logical)
        for data in (cty((b"PISOCHYN", b"KHARKIV")), cty((b"KHARKIV",)) + b"!"):
            with self.assertRaises(ValueError):
                wrap_cty(data)

    def test_asc_prefix_and_full_stt_ordinal(self):
        logical = cty(tuple(b"TEST" + f"{i:03}".encode() for i in range(257)))
        pin = hashlib.sha256(logical).hexdigest()
        sizes = (1,)*257
        t, text, o = compile_sections(logical, pinned_sha256=pin, group_sizes=sizes)
        self.assertEqual((t[-1],o[-2:]), (0,b"\0\1"))
        self.assertEqual(verify_sections(logical, pinned_sha256=pin, group_sizes=sizes,
                                        tags=t, text=text, ordinals=o)["groups"],257)
        with self.assertRaises(ValueError):
            verify_sections(logical, pinned_sha256=pin, group_sizes=sizes,
                            tags=t, text=text, ordinals=o[:-1])
        with self.assertRaises(ValueError):
            compile_sections(logical, pinned_sha256=pin, group_sizes=(256,))

    def test_poi_author_only_fields(self):
        self.assertEqual(compile_authored_category_fields(0x2233,b"Lab").key_be,b"\x22\x33")
        self.assertEqual(compile_authored_pti_labels((b"A",)*12), (b"A\0"+b"_"*35)*12)
        for v in (0xFFFF,-1,True,65536):
            with self.assertRaises(ValueError):
                compile_authored_category_fields(v,b"A")
        for name in (b"A\0", b"", b"A"*37):
            with self.assertRaises(ValueError):
                compile_authored_category_fields(123,name)

    def test_mg_independent_physical_order_and_corruption(self):
        from mg_sections import encode_fragment, inspect_fragment
        rev = "3" * 64
        payloads = {"e": b"\x2e\0" + b"efg" * 23, "w": b"\x2e\0" + b"wxyz" * 18,
                    "n": b"\x2e\0" + b"north" * 25}
        boxes = {"e": (13,31,18,35), "w": (-25,10,-9,12), "n": (-2,42,1,42)}
        approvals = {k:(rev, boxes[k], hashlib.sha256(v).hexdigest()) for k,v in payloads.items()}
        logical = ("e","w","n")
        body, meta = encode_fragment(2, rev, logical, ("n","e","w"), approvals, payloads)
        self.assertEqual(body, encode_fragment(2, rev, logical, ("n","e","w"), approvals, payloads)[0])
        rows, physical = inspect_fragment(body, 3)
        self.assertEqual(rows, tuple(approvals[k][1:] for k in logical))
        self.assertEqual(physical, (2,0,1))
        with self.assertRaises(ValueError):
            encode_fragment(2, "4"*64, logical, ("n","e","w"), approvals, payloads)
        for i in (72, 53, 50, 85, len(body)-1):
            with self.subTest(i=i), self.assertRaises(ValueError):
                inspect_fragment(body[:i]+bytes([body[i]^1])+body[i+1:], 3)
