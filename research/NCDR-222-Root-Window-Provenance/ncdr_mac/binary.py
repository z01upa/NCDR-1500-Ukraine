"""Read-only identification; no emulator, patcher, or loader."""
from pathlib import Path
import hashlib
import struct

def inspect_binary(path):
    path=Path(path)
    with path.open("rb") as h:
        size=h.seek(0,2); h.seek(0)
        sha=hashlib.sha256()
        for part in iter(lambda:h.read(1<<20),b""): sha.update(part)
        h.seek(0); head=h.read(64)
        result=dict(size=size, sha256=sha.hexdigest(), level="STATIC_VERIFIED", execution="NOT_EXECUTED")
        if not head.startswith(b"MZ"):
            result.update(format="UNKNOWN", header_hex=head.hex())
            if head.startswith(b"LK-"):
                result.update(format="SIEMENS_LK_WRAPPER_UNDECODED", identifier=head.split(b"\x00")[0].decode("ascii",errors="replace"))
            return result
        if len(head)<64: raise ValueError("truncated DOS header")
        pe=struct.unpack_from("<I",head,60)[0]
        if pe<64 or pe+24>size: raise ValueError("PE directory exceeds file")
        h.seek(pe); header=h.read(24)
        if not header.startswith(b"PE\x00\x00"): raise ValueError("invalid PE signature")
        machine,count,stamp,_,_,optional_size,flags=struct.unpack_from("<HHIIIHH",header,4)
        if count>96 or pe+24+optional_size+count*40>size: raise ValueError("PE section table exceeds file")
        opt=h.read(optional_size)
        if len(opt)<70: raise ValueError("missing PE optional header")
        magic,entry,subsystem=struct.unpack_from("<H",opt)[0],struct.unpack_from("<I",opt,16)[0],struct.unpack_from("<H",opt,68)[0]
        if magic not in (0x10b,0x20b): raise ValueError("unrecognized optional header")
        sections=[]
        for _ in range(count):
            row=h.read(40)
            virtual_size,rva,raw_size,offset=struct.unpack_from("<IIII",row,8)
            if raw_size and offset+raw_size>size: raise ValueError("section bytes exceed file")
            sections.append(dict(name=row[:8].split(b"\0")[0].decode("ascii",errors="replace"),
                                 offset=offset,raw_size=raw_size,rva=rva,virtual_size=virtual_size))
        result.update(format="PE32" if magic==0x10b else "PE32+", machine=hex(machine),
                      architecture={0x1a2:"SuperH SH3",0x1a6:"SuperH SH4",0x1a8:"SuperH SH5",0x14c:"x86",0x8664:"x86_64"}.get(machine,"UNKNOWN"),
                      subsystem={9:"Windows CE GUI",2:"Windows GUI",3:"Windows console"}.get(subsystem,subsystem),
                      timestamp=stamp,entry_rva=entry,flags=flags,sections=sections)
        return result
