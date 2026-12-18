"""Read-only mode-3 FEA cell controls for laboratory first drawing; never writes a map."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

from map_open import ISOS, as_reader, directory, entry, fea, need, profile, read
from replay_selector import public_vm

ROM_TEXT = "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"
ROW = struct.Struct(">IIH")
LIVE = struct.Struct("<IIH")
MAX_DECODED = 1_000_000  # Laboratory cap; not a device acceptance guarantee.


def unpack_cell(payload, decoded):
    need(0 < len(payload) <= decoded <= MAX_DECODED, "bad cell span")
    if len(payload) == decoded:
        return payload
    d = zlib.decompressobj()
    plain = d.decompress(payload, decoded + 1)
    need(len(plain) == decoded and d.eof and not d.unused_data and
         not d.unconsumed_tail, "bad zlib cell")
    return plain


def audit(read_at, size, stock_row=None):
    geometry = fea(read_at, size)
    reports = []
    need(geometry["levels"][0]["directory_offset"] == 100 + 76*len(geometry["levels"]),
         "gap before packed laboratory mode-3 directory")
    for index, level in enumerate(geometry["levels"]):
        start = level["directory_offset"]
        nx, ny = level["grid"]
        last = nx * ny
        directory_bytes = read_at(start, ROW.size * (last + 1))
        rows = list(ROW.iter_unpack(directory_bytes))
        need(len(rows) == last + 1, "short cell directory")
        stop = (geometry["levels"][index + 1]["directory_offset"]
                if index + 1 < len(geometry["levels"]) else size)
        need(rows[0][0] == start + len(directory_bytes) and
             rows[-1] == (stop, 0, 0), "noncontiguous cell level")
        raw_count = zlib_count = empty_count = 0
        stock_cases = {}
        for i, ((cur, logical, features), (nxt, _, _)) in enumerate(zip(rows, rows[1:])):

            need(cur <= nxt <= stop, "bad cell order")
            if cur == nxt:
                need(logical == features == 0, "nonempty zero-span cell")
                empty_count += 1
                kind = "empty"
            else:
                need(logical and features and nxt-cur <= logical <= MAX_DECODED,
                     "inconsistent physical cell size or record count")
                payload = read_at(cur, nxt-cur)
                # Equal-size streams are raw even if their prefix resembles zlib.
                is_raw = len(payload) == logical
                try:
                    unpack_cell(payload, logical)
                except zlib.error as error:
                    raise ValueError("bad zlib cell") from error
                raw_count += is_raw
                zlib_count += not is_raw
                kind = "raw" if is_raw else "zlib"
            if stock_row and (kind not in stock_cases or i == last-1):
                k = ROW.size*i
                pair = directory_bytes[k:k+2*ROW.size]
                checked = [stock_row(pair[:ROW.size]), stock_row(pair[ROW.size:])]
                need(tuple(checked[0]) == rows[i] and tuple(checked[1]) == rows[i+1],
                     "stock row decode mismatch")
                stock_cases["last" if i == last-1 else kind] = i
        reports.append({"slots": last, "raw": raw_count, "zlib": zlib_count,
                        "empty": empty_count, "last_real_logical": rows[-2][1],
                        "last_real_features": rows[-2][2], "stock_cases": stock_cases})
    return {"levels":reports, "laboratory_only":True,
            "stock_parser_scope":"post-read row bytes; no provider, I/O, inflate or draw executed"}


def stock_parser(vm_class, code):
    need(hashlib.sha256(code).hexdigest() == ROM_TEXT,"wrong NavigationRem text")
    out = 0x11000000
    sp = 0x12001000
    class Native(vm_class):
        def read(self, a, n):
            base = 0xfd1000
            if base <= a <= base+len(code)-n:
                return code[a-base:a-base+n]
            return super().read(a, n)
    vm = Native(code)
    def decode(row):
        need(len(row)==ROW.size, "not one physical directory row")
        abi = dict(r9=out, r10=sp+0x14, r11=0, r15=sp)
        data, _ = vm.run(b"", entry=0x1013384, stop_at=0x10133dc,
                         allowed=(0x1013384,0x10133dc), budget=96, abi=abi,
                         setup=lambda m:m.put(sp+0x14,row), output_size=ROW.size)
        return LIVE.unpack(data)
    return decode


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original",action="append",default=[],metavar="ID=ISO")
    p.add_argument("--profile",action="append",default=[],metavar="ID=H6")
    p.add_argument("--vm",type=Path)
    p.add_argument("--navigation-text",type=Path)
    a=p.parse_args()
    need(bool(a.original or a.profile),"no input")
    need(bool(a.vm)==bool(a.navigation_text),"provide both VM and stock text")
    decoder=None
    if a.vm:
        decoder=stock_parser(public_vm(a.vm),a.navigation_text.read_bytes())
    results={}
    for item in a.original:
        k,name=item.split("=",1)
        with Path(name).open("rb") as f:
            need(hashlib.file_digest(f,"sha256").hexdigest()==ISOS[k],"wrong ISO")
            db=directory(f,directory(f,entry(read(f,32768,2048)[156:]))["DB"])
            [(base,size)]=[span for key,span in db.items() if key.endswith(".FEA")]
            def get(o,n):
                need(0<=o<=size-n,"resource read outside extent")
                return read(f,base+o,n)
            results[k]=audit(get,size,decoder)
    for item in a.profile:
        k,name=item.split("=",1)
        _,data=profile(k,Path(name))
        results[k]=audit(as_reader(data),len(data),decoder)
    print(json.dumps({"release":"NO_GO","results":results},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
