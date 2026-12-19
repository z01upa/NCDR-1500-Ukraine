"""Read-only native CDFS pathname/extent leaves on exact original data discs.

Input bytes, path and scratch memory are explicitly host-owned. No system
hooks; no filesystem handle, device response, mounting or live open claimed.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import zlib

ISO_PINS = {
    "7178": "6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811",
    "7182": "7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28",
    "7183": "f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6",
    "7184": "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
    "7185": "ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119",
    "7186": "58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
    "7187": "9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7",
    "7188": "295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb",
}
BASELINE = "8d6a884638d8426c2827a63d80ef1a1646106bfc"
ROM_PIN = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
SECTION_PIN = "b0587883ebb45028a9fc535a1d4caa1f9bc83c080b1771cd226e12d86929646d"
VM_PIN = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
BASE = 0x871000
S = 2048
COMP = re.compile(r"[A-Za-z0-9_.$~\-]+")
VOLUME_ORD = 16
PN = 0x14000000
FR = PN+0x1000
CUR = PN+0x2000
NAME = PN+0x3000
QUERY = PN+0x4000
DEST = PN+0x5000
GUARD = b"\xa5\x5a" * 4


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def dual(raw, off, width):
    field = raw[off:off + width * 2]
    need(len(field) == width * 2, "truncated dual-endian field")
    x = int.from_bytes(field[:width], "little")
    need(x == int.from_bytes(field[width:], "big"), "dual-endian mismatch")
    return x


@dataclass(frozen=True)
class Record:
    raw: bytes
    address: int

    def check(self, total):
        b = self.raw
        need(34 <= len(b) <= 255 and b[0] == len(b)
             and 0 < b[32] <= len(b) - 33, "record size")
        need(b[1] == 0 and b[26:28] == b"\0\0" and not b[25] & 0x80, "extent indirection")
        need(self.lba <= total // S and self.size <= total - self.lba * S, "extent outside disc")

    @property
    def identifier(self):
        return self.raw[33:33 + self.raw[32]]

    @property
    def lba(self):
        return dual(self.raw, 2, 4)

    @property
    def size(self):
        return dual(self.raw, 10, 4)

    @property
    def is_dir(self):
        return bool(self.raw[25] & 2)

    def name(self, joliet=False):
        b = self.identifier
        if b in (b"\x00", b"\x01"):
            return None
        n = b.decode("utf-16be" if joliet else "ascii").split(";", 1)[0]
        need(COMP.fullmatch(n), "not a simple stock path component")
        return n


class Media:
    def __init__(self, f):
        self.f = f
        self.total = os.fstat(f.fileno()).st_size
        self.pin = hashlib.file_digest(f, "sha256").hexdigest()
        edition = {v:k for k,v in ISO_PINS.items()}
        need(self.pin in edition, "only eight pinned map originals supported, no service discs")
        self.edition = edition[self.pin]

    def read(self, start, size):
        need(0 <= start <= self.total and 0 <= size <= self.total - start, "read extent")
        got = os.pread(self.f.fileno(), size, start)
        need(len(got) == size, "short read")
        return got

    def descriptor(self, lba, kind, joliet=False):
        raw = self.read(lba * S, S)
        need(raw[:7] == bytes([kind]) + b"CD001\1" and dual(raw, 128, 2) == S,
             "wrong descriptor or sector size")
        if joliet:
            need(raw[88:91] in (b"%/@", b"%/C", b"%/E"), "not Joliet")
        rr = Record(raw[156:156+raw[156]], lba*S + 156)
        rr.check(self.total)
        need(rr.is_dir, "root not directory")
        return rr

    def dir(self, rec, joliet=False):
        need(rec.is_dir and 0 < rec.size <= 32768, "unsupported directory extent")
        raw = self.read(rec.lba * S, rec.size)
        pos, rows = 0, {}
        while pos < rec.size:
            n = raw[pos]
            if n == 0:
                pos = (pos // S + 1) * S
                continue
            need(pos + n <= rec.size and pos % S + n <= S, "record straddles sector")
            row = Record(raw[pos:pos+n], rec.lba*S+pos)
            row.check(self.total)
            pos += n
            key = row.name(joliet)
            if key is None:
                continue
            key = key.upper()
            need(key not in rows, "ambiguous directory record")
            rows[key] = row
        return rows


class Leaves:
    def __init__(self, vm_file, text, image):
        need(sha(vm_file.read_bytes()) == VM_PIN, "changed baseline VM")
        need(sha(text) == SECTION_PIN, "not the pinned stock CDFS text")
        need(sha(image) == ROM_PIN, "not the pinned addressed ROM")
        sys.path.insert(0, str(vm_file.parent))
        from s4_field_291 import VM
        from importlib.metadata import version
        need(version("pypcode") == "3.3.3", "pinned tracer version required")

        class Local(VM):
            def put(self, address, data):
                need(not (address < BASE+len(text) and address+len(data) > BASE),
                     "read-only stock text")
                return super().put(address, data)

        self.v = Local(text)
        self.v.base = BASE

    def component(self, full_path, i):
        need(len(full_path) < 128 and full_path.isascii(), "bounded pathname only")
        def setup(v):
            v.put(QUERY, full_path.encode("utf-16le") + b"\0\0")
            v.put(NAME, b"\xfe"*256 + GUARD)
        self.v.run(b"", entry=0x872D24, abi=dict(r4=NAME,r5=QUERY,r6=i),
                   setup=setup, allowed=(0x872D24,0x872D9C), budget=3500)
        got = self.v.read(NAME, 256)
        need(self.v.read(NAME+256, len(GUARD)) == GUARD, "path-output guard was touched")
        return wide(got), self.v.steps

    def project(self, record):
        n = len(record)
        need(1 <= n <= 255 and (record[0] == 0 or
             (34 <= n == record[0] and 0 < record[32] <= n-33)), "bounded record only")
        def setup(v):
            v.put(NAME, b"\xfe"*512+GUARD)
        self.v.run(record, entry=0x873008, abi=dict(r5=0x10000000,r6=NAME),
                   setup=setup, allowed=(0x873008,0x8730EE), budget=4000)
        size = self.v.regs()["r0"]
        need(self.v.read(NAME+512, len(GUARD)) == GUARD, "record-output guard was touched")
        return size, self.v.read(NAME, 512), self.v.read(0x10000000,n), self.v.steps

    def fold(self, name, query):
        where = QUERY if query else NAME
        b = (name.encode("utf-16le") + b"\0\0")
        need(len(b) < 256, "bounded name only")
        def setup(v):
            v.put(where, b + GUARD)
            v.put(FR+0x3C, struct.pack("<I", where))
        entry, stop = (0x873146,0x87316E) if query else (0x87321E,0x873250)
        self.v.run(b"", entry=entry, stop_at=stop, allowed=(entry,stop-2), setup=setup,
                   abi=dict(r14=FR,r10=0,r11=where-0x28), budget=3500,
                   allowed_extra=((0x873142,0x873144),) if query else ())
        got = self.v.read(where, len(b))
        need(self.v.read(where+len(b), len(GUARD)) == GUARD, "case-fold guard was touched")
        return wide(got), self.v.steps

    def match_extent(self, query, name, record, offset):
        n = len(query)
        need(query.isascii() and 0 < n < 128 and len(name) < 128, "bounded ASCII query")
        stamps = []
        def setup(v):
            v.put(QUERY, (query+"\0").encode("utf-16le"))
            v.put(NAME, (name+"\0").encode("utf-16le").ljust(256, b"\0"))
            v.put(FR+0x3C, struct.pack("<I",QUERY))
            v.put(FR+0x48, struct.pack("<I",1))
            v.put(CUR, struct.pack("<I",offset))
            v.put(DEST-8, GUARD + b"\xfe"*34 + GUARD)
            v.put(PN, record)
        self.v.run(b"", entry=0x8732F8, stop_at=0x87336C, allowed=(0x8732F8,0x87336A),
                   setup=setup, abi=dict(r14=FR,r8=CUR,r10=n,r9=DEST,r11=NAME-0x28,
                                        r12=len(record),r13=PN), budget=3500,
                   # The miss leaves the ordinary-compare slice; log its PC only.
                   observer=stamps.append, watch=((CUR, CUR+4, "cursor"),))
        return self.extent_result(offset, record), self.v.steps

    def extent_result(self, offset, record):
        need(int.from_bytes(self.v.read(CUR,4),"little") == offset+len(record), "wrong cursor advance")
        need(self.v.read(DEST-8,8) == self.v.read(DEST+34,8) == GUARD, "extent guard was touched")
        return struct.unpack_from("<I4xI", self.v.read(DEST+2, 12))

    def lookup_local(self, query, disk_name, record, offset):
        folded_query, sq = self.fold(query, True)
        folded_disk, sd = self.fold(disk_name, False)
        # Re-entry ABI is local; host supplies outputs of preceding bounded leaves.
        try:
            result, sm = self.match_extent(folded_query,folded_disk,record,offset)
            return result, sq + sd + sm
        except ValueError as e:
            if str(e) != "external control transfer 00873378":
                raise
            need(int.from_bytes(self.v.read(CUR,4),"little") == offset+len(record), "miss cursor")
            need(self.v.read(DEST,34) == b"\xfe"*34, "name miss modified output extent")
            return None, sq + sd + self.v.steps


def wide(raw):
    for i in range(0,len(raw),2):
        if raw[i:i+2] == b"\0\0":
            return raw[:i].decode("utf-16le")
    raise ValueError("no output terminator")


def edition_receipt(media, leaves):
    root = media.dir(media.descriptor(VOLUME_ORD,1))
    jroot = media.dir(media.descriptor(VOLUME_ORD+1,2,True),True)
    db = media.dir(root["DB"])
    jdb = media.dir(jroot["DB"],True)
    need(root.keys() == jroot.keys() and db.keys() == jdb.keys(),
         "primary/Joliet name set unexpected")
    selected = [("ROOT",k,root[k],jroot[k]) for k in ("DB","CDROM.TOC")]
    selected += [("DB",k,v,jdb[k]) for k,v in sorted(db.items())]
    rows = []
    for parent, key, primary, joliet in selected:
        full = "\\" + (("dB\\") if parent=="DB" else "") + key.lower().capitalize()
        path_name, steps = leaves.component(full, int(parent=="DB")+1)
        need(path_name.casefold() == key.casefold(), "stock segment selection mismatch")
        count, projected, unchanged, psteps = leaves.project(primary.raw)
        need(count == len(primary.raw) and unchanged == primary.raw and
             wide(projected) == primary.identifier.decode("ascii"), "stock primary record mismatch")
        expected = (primary.lba, primary.size)
        need(primary.is_dir or expected == (joliet.lba,joliet.size), "namespaces refer to different file bytes")
        got, msteps = leaves.lookup_local(path_name,wide(projected),primary.raw,primary.address % S)
        need(got == expected, "stock primary search did not resolve exact extent")
        rows.append(dict(parent=parent,key=key,lba=got[0],bytes=got[1],
                         primary_record_sha256=sha(primary.raw),
                         stock_steps=[steps,psteps,msteps]))
    primary = next(v for k,v in db.items() if k.endswith(".MP0"))
    jmp = next(v for k,v in jdb.items() if k.endswith(".MP0"))
    requested = primary.name()
    _, jab, _, jpsteps = leaves.project(jmp.raw)
    need(leaves.lookup_local(requested,wide(jab),jmp.raw,jmp.address % S)[0] is None,
         "Joliet raw record was mistaken for ASCII primary")
    _, primary_out, _, _ = leaves.project(primary.raw)
    need(leaves.lookup_local(requested[:-1]+"9",wide(primary_out),primary.raw,0)[0] is None,
         "missing map name matched")
    altered = bytearray(primary.raw)
    altered[9] ^= 1     # Only the big-endian final extent byte in this local copy.
    rejected, blank, private_record, nsteps = leaves.project(bytes(altered))
    need(rejected == 0 and not wide(blank) and private_record == b"\0"+bytes(altered[1:]),
         "did not observe local directory record rejection")
    exact = dict(media_sha256=media.pin, rows=rows, total_stock_primary_matches=len(rows),
                 shifted_namespace_distinct=True, joliet_primary_leaf_steps=jpsteps,
                 different_name_rejected=True, endian_copy_negative_steps=nsteps)
    if media.edition == "7184":
        # Host oracle only: derive p80 input from the exact extent read by the
        # stock leaf, then verify against GENESIS 001's independent pinned hashes.
        found = next(r for r in rows if r["key"] == "BNLZ.MP0")
        p80_desc = media.read(found["lba"]*S+114+80*24,24)
        off, raw_len, stored_len = struct.unpack_from("<IHH",p80_desc,16)
        need((off,raw_len,stored_len)==(18_686_688,21_578,12_740),"wrong original p80 descriptor")
        need(off + stored_len <= found["bytes"], "p80 outside resolved extent")
        raw = media.read(found["lba"]*S+off,stored_len)
        out = zlib.decompress(raw)
        p80 = {"host_raw_sha256":sha(raw),"host_decoded_sha256":sha(out),
               "stored_bytes":len(raw),"logical_bytes":len(out),
               "derived_media_lba":found["lba"]+off//S,"byte_in_first_sector":off%S}
        need(p80["host_raw_sha256"] == "eeb1718fa726253866a3f5d50b7ce999b9bcfd2f02fd978053ecf6a24126dc2c"
             and p80["host_decoded_sha256"] == "d0d078360f124fd9d583db7b7ba3eb70e6c6822e5781032130757cd564c053c9",
             "p80 does not match independent GENESIS original witness")
        exact["bnl_p80_host_only"] = p80
    return exact


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("repo",type=Path)
    p.add_argument("decoded",type=Path)
    p.add_argument("stock_modules",type=Path)
    p.add_argument("originals",type=Path,nargs="+")
    a = p.parse_args()
    d = a.repo/"research/omega-native-open-blocker-001"
    leaves = Leaves(d/"one_road/s4_field_291.py",
                    (a.stock_modules/"cdfs.dll/section_0.bin").read_bytes(),
                    (a.decoded/"addressed_image.bin").read_bytes())
    receipts = {}
    for original in a.originals:
        with original.open("rb") as fp:
            media = Media(fp)
            need(media.edition not in receipts,"duplicate input edition")
            receipts[media.edition] = edition_receipt(media,leaves)
            fp.seek(0)
            need(hashlib.file_digest(fp,"sha256").hexdigest()==media.pin,"read-only media changed")
    print(json.dumps({"scope":"stock local SH-4 path and extent leaves, host input and oracle; no live read",
                      "baseline":BASELINE,"rom_sha256":ROM_PIN,"vm_sha256":VM_PIN,
                      "cdfs_text_sha256":SECTION_PIN,"editions":receipts,
                      "live_native_map_open":False,"live_native_rom_open":False,"release":"NO_GO"},
                      indent=2,sort_keys=True))


if __name__ == "__main__":
    main()
