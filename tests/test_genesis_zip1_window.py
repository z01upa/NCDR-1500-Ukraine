import hashlib
import io
import struct
import unittest
import zlib

from src.readers.ncdx_container import NcdxContainerError, decode_bytes, iter_decoded_blocks, decode_to_stream, read_index, read_window

def fixture(data, page=3072, opaque=1979):
    blocks = [zlib.compress(data[i:i+page]) for i in range(0, len(data), page)]
    offsets = [16+4*(len(blocks)+1)]
    for b in blocks:
        offsets.append(offsets[-1]+len(b))
    return struct.pack("<4sIII", b"zip\x01", page, len(data), opaque) + struct.pack(
        f"<{len(offsets)}I", *offsets) + b"".join(blocks)

class Zip1(unittest.TestCase):
    DATA=bytes((i*73)%251 for i in range(9000))
    def test_pdx_window_and_cross_page_tail(self):
        stream=io.BytesIO(fixture(self.DATA))
        index=read_index(stream)
        for offset,size in [(94,64),(94,4096),(3071,2),(6143,10),(8192,808),(9000,0)]:
            with self.subTest(offset=offset,size=size):
                self.assertEqual(read_window(stream,index,offset,size),self.DATA[offset:offset+size])
        self.assertEqual(index.opaque_header_u32_le,1979)
    def test_stored_pages_require_explicit_native_profile(self):
        raw=b"POI"+bytes(3069)
        wrap=lambda body: struct.pack("<4sIII2I",b"zip\x01",3072,3072,0,24,24+len(body))+body
        stream=io.BytesIO(wrap(raw)); idx=read_index(stream)
        with self.assertRaises(NcdxContainerError):
            read_window(stream,idx,0,3)
        profile="native_equal_size_stored"
        self.assertEqual(read_window(stream,idx,0,3,page_profile=profile),b"POI")
        self.assertEqual(list(iter_decoded_blocks(stream,idx,page_profile=profile)),[(0,raw)])
        broken=io.BytesIO(wrap(b"not a stream")); idx=read_index(broken)
        with self.assertRaises(NcdxContainerError):
            read_window(broken,idx,0,3,page_profile=profile)
        with self.assertRaises(NcdxContainerError):
            read_window(stream,read_index(stream),0,0,page_profile="guess")

    def test_window_limits(self):
        stream=io.BytesIO(fixture(self.DATA));index=read_index(stream)
        for pair in [(-1,2),(1,-1),(9000,1),(9001,0),(True,1)]:
            with self.subTest(pair=pair),self.assertRaises(NcdxContainerError):
                read_window(stream,index,*pair)
        with self.assertRaises(NcdxContainerError):
            read_window(stream,index,94,64,max_window_bytes=63)
    def test_only_touched_pages_read_in_window(self):
        encoded=bytearray(fixture(self.DATA)); i=read_index(io.BytesIO(encoded))
        encoded[i.offsets[1]]=0
        stream=io.BytesIO(encoded); idx=read_index(stream)
        self.assertEqual(read_window(stream,idx,94,64),self.DATA[94:158])
        with self.assertRaises(NcdxContainerError):
            read_window(stream,idx,94,4096)
        with self.assertRaises(NcdxContainerError):
            decode_bytes(encoded)
    def test_trailing_and_table_mutations_rejected(self):
        valid=fixture(self.DATA)
        for pos,val in [(4,0),(8,0),(16,16),(20,1)]:
            with self.subTest(pos=pos,val=val),self.assertRaises(NcdxContainerError):
                data=bytearray(valid);struct.pack_into("<I",data,pos,val);decode_bytes(data)
        with self.assertRaises(NcdxContainerError):
            decode_bytes(valid+b"\0")
    def test_bounded_deflate_length(self):
        data=bytearray(fixture(b"x"*12, page=3072));struct.pack_into("<I",data,8,11)
        with self.assertRaises(NcdxContainerError):
            decode_bytes(data)
    def test_streaming_digest_covers_all_pages(self):
        output=io.BytesIO()
        result=decode_to_stream(io.BytesIO(fixture(self.DATA)),output)
        self.assertEqual(output.getvalue(),self.DATA)
        self.assertEqual(result["decoded_sha256"],hashlib.sha256(self.DATA).hexdigest())

if __name__ == "__main__":
    unittest.main()
