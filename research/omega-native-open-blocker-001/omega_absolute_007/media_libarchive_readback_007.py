"""Independent enumeration using libarchive; never opens a guest file handle."""
import argparse
import ctypes as C
import ctypes.util
import hashlib
import json
from pathlib import Path

from media_layout_007 import BASE, PIN


def library():
    a=C.CDLL(ctypes.util.find_library("archive"))
    v=C.c_void_p; i=C.c_int; b=C.c_char_p
    for name, out, ins in [
        ("archive_read_new",v,[]), ("archive_read_support_format_iso9660",i,[v]),
        ("archive_read_open_filename",i,[v,b,C.c_size_t]),
        ("archive_read_next_header",i,[v,C.POINTER(v)]),
        ("archive_entry_size",C.c_int64,[v]), ("archive_entry_filetype",i,[v]),
        ("archive_entry_pathname",b,[v]), ("archive_read_free",i,[v]),
        ("archive_version_string",b,[])
    ]:
        f=getattr(a,name); f.argtypes=ins; f.restype=out
    return a


def count(a,path,sha):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream,"sha256").hexdigest()!=sha: raise ValueError("wrong ISO")
    h=a.archive_read_new()
    if not h: raise RuntimeError("cannot allocate libarchive reader")
    try:
        if a.archive_read_support_format_iso9660(h) or a.archive_read_open_filename(h,bytes(path),2048*32):
            raise ValueError("cannot open ISO")
        ent=C.c_void_p()
        seen=set(); dc=bytes_total=num=0
        while True:
            k=a.archive_read_next_header(h,C.byref(ent))
            if k==1: break
            if k!=0: raise ValueError(f"directory enumeration status {k}")
            if a.archive_entry_filetype(ent)!=0o100000: continue
            name=a.archive_entry_pathname(ent).decode("utf-8").removeprefix("./")
            if name in seen: raise ValueError("repeated path")
            seen.add(name)
            size=a.archive_entry_size(ent)
            if size<0: raise ValueError("negative length")
            bytes_total+=size;num+=1
            dc+=name.upper().startswith("DB/")
        return num,bytes_total,dc
    finally:
        a.archive_read_free(h)


def verify(folder, reference):
    r=reference["editions"]
    a=library()
    rows={}
    for k,sha in PIN.items():
        got=count(a,folder/f"CD_{k}.iso",sha)
        if got != (r[k]["file_records"][0],r[k]["primary_payload_bytes"],r[k]["db_file_count"]):
            raise ValueError(f"independent inventory disagrees on {k}: {got}")
        rows[k]={"files":got[0],"logical_payload_bytes":got[1],"db_files":got[2]}
    return {"base":BASE,"libarchive":a.archive_version_string().decode("ascii"),
            "match":rows,"scope":"host reader cross-check, not native CDFS","release":"NO_GO"}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("originals",type=Path);p.add_argument("reference",type=Path);args=p.parse_args()
    print(json.dumps(verify(args.originals,json.loads(args.reference.read_text())),sort_keys=True,indent=2))
