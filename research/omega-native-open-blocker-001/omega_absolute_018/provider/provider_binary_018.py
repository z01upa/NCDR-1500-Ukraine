"""Inspect an ordinary, operator-built probe without mapping or executing it."""
from __future__ import annotations
from pathlib import Path
from dataclasses import dataclass
from argparse import ArgumentParser
import hashlib
import json
import struct

BASE17 = "712d4f60d86d3ce3b36453929fe5386ffc755605"
EXPORT17 = "d09542606f7d5743cc0e2a60598685262270d68acb7e2e4df4adb2374ab81763"
APP_APIS = frozenset(("ReadFile", "CreateFileW", "CloseHandle", "GetLastError",
                      "GetFileAttributesW", "GetFileSize"))
MAX = 8 * 1024 * 1024
SH4_PE, CE_GUI = 0x1A6, 9
SH_ELF = 42


def require(x, reason):
    if not x:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def regular(path, maximum=MAX):
    require(path.is_file() and not path.is_symlink(), "ordinary, non-symlink input required")
    with path.open("rb") as inp:
        b = inp.read(maximum + 1)
    require(len(b) <= maximum, "input exceeds size cap")
    return b


def export_reference(path):
    data = regular(path, 16 * 1024)
    require(sha(data) == EXPORT17, "immutable 017 export reference mismatch")
    return json.loads(data)["exports"]


def ub(data, p, fmt):
    require(p >= 0 and p + struct.calcsize("<" + fmt) <= len(data), "truncated binary metadata")
    return struct.unpack_from("<" + fmt, data, p)


@dataclass(frozen=True)
class Section:
    address: int
    backing: int
    bytes: int
    virtual_bytes: int
    flags: int


class ParsedPE:
    def __init__(self, data):
        require(data.startswith(b"MZ"), "not an MZ file")
        pointer = ub(data, 60, "I")[0]
        require(pointer >= 64 and data[pointer:pointer+4] == b"PE\0\0", "not a PE image")
        file = pointer + 4
        (self.machine, n, _, _, _, optsize, self.flags) = ub(data, file, "HHIIIHH")
        o = file + 20
        (self.magic,) = ub(data, o, "H")
        require(self.magic in (0x10B, 0x20B) and 1 <= n <= 64, "unsupported PE shape")
        self.width = 4 if self.magic == 0x10B else 8
        count_off = 92 if self.width == 4 else 108
        require(optsize >= count_off + 4 and o + optsize + 40*n <= len(data), "truncated PE headers")
        (self.entry,) = ub(data, o+16, "I")
        (self.subsystem_version) = ub(data, o+48, "HH")
        (self.subsystem,) = ub(data, o+68, "H")
        (dirs,) = ub(data, o+count_off, "I")
        require(dirs <= (optsize-count_off-4)//8, "truncated PE directories")
        self.dirs = [ub(data, o+count_off+4+i*8, "II") for i in range(dirs)]
        self.sec = []
        self.data = data
        for i in range(n):
            s = o+optsize+40*i
            virtual, address, raw, backing = ub(data, s+8, "IIII")
            flags, = ub(data, s+36, "I")
            require(not raw or (backing >= o+optsize+40*n and backing+raw <= len(data)),
                    "section outside file or overlapping headers")
            require(address+max(raw, virtual) <= 1<<32, "section RVA wraps")
            self.sec.append(Section(address, backing, raw, virtual, flags))
        for i,m in enumerate(self.sec):
            for k in self.sec[:i]:
                require(not (m.address < k.address+max(k.bytes,k.virtual_bytes)
                             and k.address < m.address+max(m.bytes,m.virtual_bytes)),
                        "overlapping PE virtual sections")
                require(not (m.bytes and k.bytes and m.backing < k.backing+k.bytes
                             and k.backing < m.backing+m.bytes), "overlapping PE raw sections")

    def locate(self, rva, size=1):
        matches = [s for s in self.sec if s.address <= rva and rva+size <= s.address+s.bytes]
        require(size > 0 and len(matches)==1, "RVA not backed by one PE section")
        s = matches[0]
        return s, s.backing+rva-s.address

    def rd(self, rva, fmt):
        _, here = self.locate(rva, struct.calcsize("<"+fmt))
        return ub(self.data, here, fmt)

    def cstring(self, rva):
        sec, p = self.locate(rva)
        end = self.data.find(b"\0",p,min(p+256, sec.backing+sec.bytes))
        require(p < end, "unterminated or empty PE import string")
        label = self.data[p:end].decode("ascii")
        require(all(32 < ord(c) < 127 for c in label), "non-label import string")
        return label

    def directory(self, n):
        return self.dirs[n] if n < len(self.dirs) else (0,0)

    def imports(self):
        start,size = self.directory(1)
        if (start,size)==(0,0):
            return []
        require(start and 20 <= size <= 65536, "bad import descriptor extent")
        self.locate(start,size)
        result=[]
        term=False
        for j in range(0,size-19,20):
            lookup,timestamp,chain,name,key=self.rd(start+j,"IIIII")
            if not any((lookup,timestamp,chain,name,key)):
                term=True
                break
            require(name and key and not timestamp and not chain, "late/bound imports need separate review")
            lib=self.cstring(name)
            for i in range(256):
                offset=i*self.width
                form="I" if self.width==4 else "Q"
                token,=self.rd((lookup or key)+offset,form)
                target,=self.rd(key+offset,form)
                require(token==target, "pre-load import lookup and address entries differ")
                if not token: break
                bit=1<<(self.width*8-1)
                if token&bit:
                    ord_=token^bit
                    require(0<ord_<=0xffff,"invalid import ordinal")
                    result.append([lib,"ordinal",ord_])
                else:
                    self.locate(token,3)
                    result.append([lib,"name",self.cstring(token+2)])
            else:
                raise ValueError("unbounded import thunk list")
        require(term, "no bounded import descriptor terminator")
        require(len({tuple(s) for s in result})==len(result), "duplicate PE import")
        return sorted(result)


def classify(data, exports):
    result={"schema":"omega018.static-probe-image.v1","candidate_sha256":sha(data),
            "candidate_bytes":len(data),"installed":False,"executed":False,
            "proves_boot_or_w32a":False,"new_gates_promoted":[],"release":"BLOCKER 001 / NO_GO"}
    if data.startswith(b"\x7fELF"):
        cls,enc=data[4:6]
        require(cls in (1,2) and enc in (1,2) and len(data)>=40, "invalid ELF class")
        m=int.from_bytes(data[18:20],"little" if enc==1 else "big")
        et=int.from_bytes(data[16:18],"little" if enc==1 else "big")
        ef_off,ef_size=(36,4) if cls==1 else (48,4)
        require(len(data)>=ef_off+ef_size,"invalid ELF header length")
        ef=int.from_bytes(data[ef_off:ef_off+ef_size],"little" if enc==1 else "big")
        result.update({"format":"ELF32" if cls==1 else "ELF64","endianness":"little" if enc==1 else "big",
                       "machine":m,"elf_flags":ef,"elf_type":et,
                       "reason":"ELF is not Windows CE PE/COFF, even with a SuperH machine ID",
                       "passes_static_probe_contract":False})
        return result
    img=ParsedPE(data)
    have,extra=set(),[]
    imports=img.imports()
    ordinal={row["ordinal"]:symbol for symbol,row in exports.items() if row["named_export_present"]}
    for lib,mode,name in imports:
        symbol=name if mode=="name" else ordinal.get(name)
        if lib.lower()=="coredll.dll" and symbol in APP_APIS and exports.get(symbol,{}).get("named_export_present"):
            have.add(symbol)
        else:
            extra.append([lib,mode,name])
    reason=[]
    if img.width!=4 or img.machine!=SH4_PE: reason.append("not explicitly little-endian SuperH-4 PE32")
    if img.subsystem!=CE_GUI or not (0,0)<img.subsystem_version<=(2,12):
        reason.append("not an explicit CE GUI subsystem at or below the target version")
    if not img.flags&2 or img.flags&0x2000: reason.append("not an ordinary program image")
    if not img.entry or not img.locate(img.entry,2)[0].flags & 0x20000000:
        reason.append("entry point not backed by executable source bytes")
    if img.directory(13)!=(0,0): reason.append("delay import requires separate review")
    if have!=APP_APIS: reason.append("required probe imports missing from exact public export cross-check")
    if extra: reason.append("additional imports require separate SDK review")
    result.update({"format":"PE32" if img.width==4 else "PE32+","machine":img.machine,
      "subsystem":img.subsystem,"minimum_subsystem_version":list(img.subsystem_version),"imports":imports,
      "recognized_required_public_imports":sorted(have),"extra_imports_require_review":extra,
      "passes_static_probe_contract":not reason,"static_limitations":reason,
      "scope":"static format and import target cross-check; not SDK provenance, startup ABI, load or runtime"})
    return result


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("candidate",type=Path)
    p.add_argument("--exports",type=Path,required=True)
    a=p.parse_args()
    try:
        d=classify(regular(a.candidate),export_reference(a.exports))
    except (ValueError,OSError,KeyError,UnicodeError) as ex:
        p.exit(2,"Candidate metadata rejected: "+str(ex)+"\n")
    print(json.dumps(d,indent=2,sort_keys=True))
    return 0 if d["passes_static_probe_contract"] else 3


if __name__=="__main__":
    raise SystemExit(main())
