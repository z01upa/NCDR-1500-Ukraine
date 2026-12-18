"""S7 logical/physical edge and count controls; synthetic lab graph only."""
import struct
import unittest
import zlib

from mp0_s7_container import CAP, CapacityError, HEADER, NO_GO, ROW, S7, canonical, layout
from mp0_s7_container import logical_chunk, repack_checked, stored_chunk, strict_json
from NCDR224_INDEPENDENT_VERIFIER import read


def two_nodes(tail_bytes=b""):
    s0 = struct.pack("<HiiHh",1,0,0,10,7)
    node = b"\x01\x00" + b"\x00"*8
    s4 = node+node
    s5 = struct.pack("<H4sHHI",0,b"EDGE",0,1,123)
    sections = [s0,b"",b"",b"",s4,s5,b"",b"",b"",b"",tail_bytes]
    counts = [2,0,0,0,2,1,0,0,0,0,0]
    addr = 46
    offsets = []
    for s,n in zip(sections,counts):
        offsets.append(struct.pack("<HH",addr,n))
        addr += len(s)
    return b"".join(offsets)+struct.pack("<H",len(tail_bytes))+b"".join(sections)


def image(pages, physical=None, *, extent_code=False):
    n = len(pages)
    head = bytearray(114);head[:len(NO_GO)] = NO_GO
    struct.pack_into("<I",head,86,n)
    struct.pack_into("<H",head,112,n)
    entries = [None]*n
    aux = bytes(range(4*n))
    off = HEADER + 28*n
    data = bytearray()
    for p in range(n) if physical is None else physical:
        b = stored_chunk(pages[p])
        entries[p] = ROW.pack(p,p,p+1,p+3,off,len(pages[p]),len(b))
        data.extend(b)
        off += len(b)
    if extent_code:
        struct.pack_into("<I",head,90,len(data))
    return bytes(head)+b"".join(entries)+aux+bytes(data)


class Container(unittest.TestCase):
    def test_round_trip_reversed_physical_catalogue_and_exact_read(self):
        org = image([two_nodes(b"kept"),two_nodes()], physical=(1,0))
        a = S7.pack(0,0,7)
        out,result = repack_checked(org,{0:a},read,10)
        replay,again = repack_checked(org,{0:a},read,10)
        self.assertEqual((out,result),(replay,again))
        rows,aux,order,declared = layout(out)
        self.assertEqual((aux,order,declared),(bytes(range(8)),[1,0],0))
        self.assertEqual(out[:114],org[:114])
        self.assertEqual(sum(result[k] for k in ("S7_rows","S8_rows","S9_rows")),1)
        self.assertEqual(read(logical_chunk(out,rows[0]))["sections"][7],a)
        self.assertEqual(read(logical_chunk(out,rows[0]))["sections"][10],b"kept")
        self.assertEqual(logical_chunk(out,rows[1]),two_nodes())

    def test_uint16_border_and_all_overflow_diagnostics(self):
        b = two_nodes(bytes(CAP-7-len(two_nodes())))
        out,meta = repack_checked(image([b]),{0:S7.pack(0,0,0)},read,1)
        self.assertEqual(meta["max_logical_parcel"],CAP)
        bigger = two_nodes(bytes(CAP-6-len(two_nodes())))
        wire = S7.pack(0,0,0)
        with self.assertRaises(CapacityError) as ctx:
            repack_checked(image([bigger,bigger]),{0:wire,1:wire},read,1)
        self.assertEqual([row["parcel"] for row in ctx.exception.rows],[0,1])
        self.assertEqual([row["required_logical_bytes"] for row in ctx.exception.rows],[65536,65536])

    def test_observed_address_status_case_fails_closed(self):
        no = image([two_nodes()])
        wire = S7.pack(0,0,0)
        patched,_ = repack_checked(no,{0:wire},read,1)
        with self.assertRaisesRegex(ValueError,"addressed source"):
            repack_checked(patched,{0:wire},read,1)
        for rows in ({0:wire+wire},{0:S7.pack(0,1,0)},{0:S7.pack(1,0,0)},
                     {0:S7.pack(0,0,1)},{0:wire+b"X"},{1:wire},{}):
            with self.assertRaises(ValueError):
                repack_checked(no,rows,read,1)

    def test_bad_descriptor_header_and_extent(self):
        orig = image([two_nodes()],extent_code=True)
        out,meta = repack_checked(orig,{0:S7.pack(0,0,0)},read,1)
        self.assertEqual(int.from_bytes(out[90:94],"little"),len(out)-142)
        for byte,value in ((13,b"E"),(86,b"\x02"),(90,b"\xff"),(114+16,b"\x00")):
            edit = orig[:byte]+value+orig[byte+len(value):]
            self.assertNotEqual(edit,orig)
            with self.assertRaises(ValueError):
                layout(edit)
        with self.assertRaises(ValueError):
            layout(orig+b"a")

    def test_compressed_extent_equals_stream_and_direct_fallback(self):
        from random import Random
        raw = Random(194).randbytes(200)
        self.assertEqual(len(stored_chunk(raw)),len(raw))
        source = two_nodes(b"\x00"*400)
        self.assertLess(len(stored_chunk(source)),len(source))
        altered = bytearray(image([source])); altered[-1] ^= 1
        with self.assertRaises((zlib.error,ValueError)):
            repack_checked(bytes(altered),{0:S7.pack(0,0,0)},read,1)

    def test_s5_local_width_guard_even_if_S7_row_names_ord0(self):
        orig = image([two_nodes()])
        def oversized(src):
            d = read(src);d["edges"] *= 4097;return d
        with self.assertRaisesRegex(ValueError,"12-bit"):
            repack_checked(orig,{0:S7.pack(0,0,0)},oversized,1)

    def test_canonical_and_duplicate_json(self):
        self.assertEqual(canonical({"b":1,"a":2}),b'{"a":2,"b":1}')
        for bad in ('{"a":1,"a":1}', '{"a":NaN}'):
            with self.assertRaises(ValueError):
                strict_json(bad)


if __name__=="__main__":
    unittest.main()
