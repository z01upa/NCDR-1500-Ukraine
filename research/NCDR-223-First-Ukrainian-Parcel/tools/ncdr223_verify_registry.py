#!/usr/bin/env python3
"""Raw SH4 literal/instruction verifier and independent original-media lookup.
Static reconstruction, not execution of the filesystem or registry.
"""
import argparse, hashlib, json, re, struct
from pathlib import Path

def sha(d): return hashlib.sha256(d).hexdigest()
def verify(module, dirs):
    text=(module/'section_0.bin').read_bytes()
    ro=(module/'section_1.bin').read_bytes()
    data=(module/'section_2.bin').read_bytes()
    if (sha(text),sha(ro),sha(data))!=(
      '91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9',
      '87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751',
      'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'):
        raise ValueError("recovered module hash mismatch")
    def raw(pc): return text[pc-0x02fd1000:pc-0x02fd1000+2]
    def cstr(va): return ro[va-0x030b4000:].split(b'\0',1)[0].decode('ascii')
    def ptr(pc):
        w=int.from_bytes(raw(pc),'little')
        if w>>12 !=13: raise ValueError('not mov.l literal')
        va=((pc+4)&~3)+4*(w&255)
        return int.from_bytes(text[va-0x02fd1000:va-0x02fd1000+4],'little')+0x02000000
    def bsr(pc):
        w=int.from_bytes(raw(pc),'little')
        if w>>12!=11: raise ValueError('not BSR')
        return pc+4+2*((w&0x7ff)-(w&0x800))
    branches={0x301ad04:0x301ad7c,0x3054690:0x305483c,0x30546ce:0x3054980,0x305476e:0x3054a6c,0x3054f10:0x3054f40,0x3054fd8:0x30550a0,0x3055100:0x305538c,0x305513a:0x305538c}
    if any(bsr(i)!=j for i,j in branches.items()): raise ValueError('dispatch mismatch')
    bindings={0x301ad9c:0x300cf04,0x301adbc:0x301e4bc,0x301e55e:0x305464c,0x3015e34:0x30bfd7c}
    bindings.update({0x301600c:0x30bfde4,0x3054ed0:0x30c7198,0x3055120:0x30c7198,0x30549fc:0x3137540,0x3054a18:0x30bd060,0x3054a2e:0x30d89bc,0x3054a3c:0x30c716c,0x3054a48:0x30c5370,0x3054a4e:0x3137460,0x3010946:0x30d7008,0x3010948:0x30bd100})
    if any(ptr(i)!=j for i,j in bindings.items()): raise ValueError('literal pointer mismatch')
    literals={hex(va):cstr(va) for va in (0x30bfd7c,0x30bfde4,0x30c7198,0x30bd060,0x30c716c,0x30c5370,0x30bd100)}
    kind,selector=2,0
    code=32+selector
    typ=struct.unpack_from('<I',data,0x30d89bc-0x30d7000+4*code)[0]
    if (literals,typ)!=({'0x30bfd7c':'zone.cfg','0x30bfde4':'mp','0x30c7198':'\\CDROM\\db','0x30bd060':'\\','0x30c716c':'z','0x30c5370':'.','0x30bd100':'rb'},2):
        raise ValueError(f'literal or type mismatch: {literals!r}, {typ}')
    controls=[]
    for d in dirs:
        cfg=(d/'ZONE.CFG').read_bytes()
        m=re.fullmatch(rb'([a-zA-Z]{1,3})\s*=\s*(\S+)\s+(\d+)\s+(\d+)\s+([0-9]+)\r?\n?',cfg)
        if not m: raise ValueError(f'{d}: not a single shipped zone configuration in control grammar')
        stem, source_path, selector_string, dataset_label, type_digits = [v.decode() for v in m.groups()]
        # ordinal 0 opener is known; no mapping of the public meaning of each numeric token assumed.
        name=stem+('z' if typ!=4 else '')+'.'+'mp'+str(selector)
        matches=[f for f in d.iterdir() if f.name.casefold()==name.casefold()]
        if len(matches)!=1: raise ValueError(f'{d}: expected one exact case-insensitive basename')
        with matches[0].open('rb') as f:
            acc=hashlib.sha256()
            for chunk in iter(lambda:f.read(1<<20),b""): acc.update(chunk)
            checksum=acc.hexdigest()
            f.seek(94); hdr=f.read(20)
        controls.append(dict(zone_stem=stem, original_path_token=source_path, config_tokens=[selector_string,dataset_label,type_digits], zone_cfg_sha256=sha(cfg), constructed_oem_path=literals['0x30c7198']+'\\'+name, original_basename=matches[0].name, original_size=matches[0].stat().st_size, original_mp0_sha256=checksum, header20_hex=hdr.hex(), header_bounds_i32=struct.unpack_from('<4i',hdr)))
    pc=[0x301ad02,0x301ad04,0x300cf10,0x300cf36,0x301e560,0x3016002,0x3016024,0x301602e,0x3055102,0x305513c,0x30549fe,0x3054a00,0x3054a22,0x3054a30,0x3054a32,0x3054a3e,0x3054a58,0x301094c,0x3054efc,0x301e516,0x30546ce,0x305476e]
    return dict(status='STATIC_RESOURCE_BASENAME_VERIFIED',scope='Static derivation and independent original-media correspondence; not a live WinCE mount or loaded resource handle',
        kind=kind,selector=selector,resource_type_index=code,type_table_value=typ,literals=literals,
        bytes={hex(a):raw(a).hex() for a in pc}, bsr={hex(k):hex(v) for k,v in branches.items()},
        normalized_movl_literal_pointers={hex(k):hex(v) for k,v in bindings.items()},controls=controls,
        caveats=['0x03054980 receives a zone index via resource selection; identities and ordering for multiple simultaneous zones not proven','Resource type is 32, distinct from the separate uint16 resource/session key','Cache/vtable state and actual executed opens are unverified','Adding a new zone is not proven; configuration parser gates, companion requirements and mount behavior remain open'])
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('module',type=Path)
    p.add_argument('dirs',type=Path,nargs=3)
    a=p.parse_args()
    print(json.dumps(verify(a.module,a.dirs),indent=2))
