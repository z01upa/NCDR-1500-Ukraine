"""Cross-check the NEW 6/7-sector boundary controls with libarchive, not CE."""
import argparse
import ctypes as C
import ctypes.util
from hashlib import sha256
import json
from pathlib import Path
import sys


def libarchive_member(path, member, offset, count):
    lib = C.CDLL(ctypes.util.find_library('archive') or 'libarchive.so.13')
    def bind(name, restype, *argtypes):
        f = getattr(lib, name)
        f.restype = restype
        f.argtypes = argtypes
        return f
    P, I, Z, U = C.c_void_p,C.c_int,C.c_size_t,C.c_char_p
    new = bind('archive_read_new', P)
    support = bind('archive_read_support_format_iso9660', I, P)
    opn = bind('archive_read_open_filename', I, P, U, Z)
    nxt = bind('archive_read_next_header', I, P, C.POINTER(P))
    skip = bind('archive_read_data_skip', I, P)
    name = bind('archive_entry_pathname', U, P)
    read = bind('archive_read_data', C.c_ssize_t, P, P, Z)
    release = bind('archive_read_free', I, P)
    ver = bind('archive_version_string', U)
    a = new()
    if not a:
        raise RuntimeError('cannot open libarchive')
    try:
        if support(a) != 0 or opn(a,bytes(path),65536) != 0:
            raise RuntimeError('ISO reader did not open')
        e = P()
        while (r := nxt(a,C.byref(e))) == 0:
            got = name(e)
            if got is None:
                raise RuntimeError('ISO entry without name')
            if got.decode().upper().lstrip('./').split(';')[0] == member:
                buf = C.create_string_buffer(65536)
                def take(n, retain):
                    out = bytearray()
                    left = n
                    while left:
                        k=read(a,buf,min(len(buf),left))
                        if not 0 < k <= left:
                            raise RuntimeError('libarchive returned short/invalid read')
                        if retain:
                            out.extend(buf.raw[:k])
                        left -= k
                    return bytes(out)
                take(offset,False)
                return take(count,True),ver().decode()
            if skip(a) != 0:
                raise RuntimeError('unexpected libarchive skip result')
        raise RuntimeError(f'member not recovered (status {r})')
    finally:
        release(a)


def run(iso, root, reference):
    sys.path.insert(0,str(root/'genesis_001'))
    from physical_witness import StockISO, STOCK
    cases = reference['cases']
    offset, member = 18686688,'DB/BNLZ.MP0'
    if set(x['requested_byte_count'] for x in cases)!={11551,11552,11553,12740} or \
            any(x['file_offset']!=offset for x in cases) or reference['original_iso_sha256']!=STOCK:
        raise ValueError('wrong control receipt')
    with iso.open('rb') as f:
        disc=StockISO(f)
        mp0=disc.entries(disc.entries(disc.root)['DB'])['BNLZ.MP0']
        std,version=libarchive_member(iso,member,offset,12740)
        result=[]
        for x in cases:
            n=x['requested_byte_count']
            b=disc.file(mp0,offset,n)
            if std[:n] != b or sha256(b).hexdigest() != x['offline_sha256']:
                raise ValueError('byte/receipt disagreement')
            result.append({'size':n,'byte_equal':True,'sha256':sha256(b).hexdigest()})
    return dict(reader=version,case_results=result,provider_read=False,release='NO_GO',
                scope='independent host readers only, never a native G7 claim')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path)
    p.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent)
    p.add_argument('--reference',type=Path,default=Path(__file__).with_name('cdfs_threshold.json'))
    a=p.parse_args()
    print(json.dumps(run(a.iso,a.root,json.loads(a.reference.read_text())),sort_keys=True,indent=2))
