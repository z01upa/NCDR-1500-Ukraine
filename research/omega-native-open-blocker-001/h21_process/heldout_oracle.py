"""Second independent oracle only for the three H21 stock controls."""
import ctypes as C
import hashlib, json, struct, sys
from pathlib import Path

mp=Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(mp).hexdigest()=="5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"
r=json.loads(Path(sys.argv[2]).read_text())
lib=C.CDLL('libdeflate.so.0')
lib.libdeflate_alloc_decompressor.restype=C.c_void_p
lib.libdeflate_zlib_decompress_ex.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t),C.POINTER(C.c_size_t)]
lib.libdeflate_free_decompressor.argtypes=[C.c_void_p]
d=lib.libdeflate_alloc_decompressor()
assert d
try:
    for idx,proof in [(4211,r["fixed"][2]),*((x["parcel"],x) for x in r["dynamic"])]:
        off,expected,n=struct.unpack_from('<IHH',mp,114+24*idx+16)
        member=mp[off:off+n]
        out=C.create_string_buffer(expected)
        gotin=C.c_size_t(); gotout=C.c_size_t()
        status=lib.libdeflate_zlib_decompress_ex(d,member,n,out,expected,C.byref(gotin),C.byref(gotout))
        assert (status,gotin.value,gotout.value)==(0,n,expected)
        assert hashlib.sha256(member).hexdigest()==proof["wire_sha256"]
        assert hashlib.sha256(out.raw).hexdigest()==proof["out_sha256"]
        print(idx,n,expected,proof["out_sha256"])
finally:
    lib.libdeflate_free_decompressor(d)
