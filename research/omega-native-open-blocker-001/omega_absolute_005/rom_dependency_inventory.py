"""Read-only PE/CE2 E32/O32 import closure from exact restored NCDR ROM.

This is an inventory of static imports/exports, not a system loader, API
set registry, module bootstrapper or permission/access checker. Never
publishes raw ROM data or invents an import target.
"""
from __future__ import annotations
from argparse import ArgumentParser
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import unpack_from, unpack
import json

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
ROM = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
COVERAGE = "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738"
RESTORE_MANIFEST = "28d16d1263eaef12020d708438ea5e19b13966ddaa2adcc6df7d8d1d21f2f595"
ROMHDR, IMAGE_BASE, BYTE_TABLE = 0x8D2F66CC, 0x8C1F0000, 17852192

WATCH = {
    "kernel": ["nk.exe", "coredll.dll"],
    "server_and_optical": ["filesys.exe", "device.exe", "cdfs.dll", "fsdmgr.dll", "atapi.dll"],
    "application_media": ["NaviMain.exe", "NavigationRem.dll", "NaviDB.dll",
                          "RM_Handler.dll", "RM_HandlerProxyStub.dll",
                          "CDPCore.dll", "CDPH_Control.dll", "COMP.exe",
                          "COMPFilesystem.dll", "ole32.dll"],
    "graphics": ["gwes.exe", "ddi.dll", "gdisub.dll", "GFX.dll",
                 "ddraw.dll", "ddcore.dll", "ddstub.dll", "DisplayArb.dll", "mmidis.exe"],
}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def dig(data):
    return sha256(data).hexdigest()


def pin(path, want):
    material = path.read_bytes()
    require(dig(material) == want, f"wrong {path.name} revision")
    return material


@dataclass(frozen=True)
class Section:
    index: int
    rva: int
    size: int
    rom_va: int
    slot_va: int
    flags: int
    data: bytes


class Module:
    def __init__(self, name, e32, sections):
        self.name = name
        (self.count, self.flags, self.entry, self.linkbase, major, minor,
         _, self.virtual_size, subsystem) = unpack_from("<HHIIHHIIH", e32)
        require((major, minor, subsystem) == (2, 12, 9) and self.count == len(sections),
                f"{name}: E32 version/layout")
        self.dirs = [unpack_from("<2I", e32, 28 + 8*i) for i in range(9)]
        self.sections = sorted(sections, key=lambda s: (s.rva, -len(s.data)))
        self.executable_count=sum(bool(s.flags&0x20000000 and s.size) for s in sections)
        require(sum(bool(s.rva<=self.entry<s.rva+s.size and s.flags&0x20000000) for s in sections)==1,
                f"{name}: E32 entry not in a unique executable section")
        self.export_holes = set()
        self.exports, self.symbols = self.export_table()
        self.imports = self.import_table()

    def sec(self, rva, size, *, stored=True):
        covers = [s for s in self.sections if s.rva <= rva and
                  rva+size <= s.rva+(len(s.data) if stored else s.size)]
        if not stored and len(covers) > 1:
            # A zero-only alias overlaps one initialized directory section in
            # the kernel; named exports never resolve into the common alias.
            covers = [s for s in covers if s.data]
        require(len(covers)==1, f"{self.name}: unavailable/ambiguous RVA {rva:08x}/{size}")
        return covers[0]

    def read(self, rva, n):
        s = self.sec(rva,n,stored=False)
        # O32 virtual extent explicitly defines a zero-filled tail. Copy
        # only from that extent, never from outside the selected section.
        return s.data[rva-s.rva:rva-s.rva+n].ljust(n,b"\0")

    def uint(self, rva, n=4):
        return int.from_bytes(self.read(rva,n),"little")

    def cstring(self, rva, limit=4096):
        s = self.sec(rva,1,stored=False)
        i = rva-s.rva; stop=min(i+limit,s.size)
        raw=s.data[i:stop].ljust(stop-i,b"\0")
        j = raw.find(b"\0")
        require(j>=0, f"{self.name}: unterminated string at {rva:08x}")
        return raw[:j].decode("ascii")

    def export_table(self):
        rva, length = self.dirs[0]
        if not rva and not length:
            return {}, {}
        require(length >= 40, f"{self.name}: short export directory")
        (_,_,_,_,module_name, ordinal_base, count, nnames, addresses,
         strings, ordinals) = unpack("<IIHHIIIIIII", self.read(rva, 40))
        require(0 <= nnames <= count <= 65535, f"{self.name}: export table counts")
        self.cstring(module_name)
        funcs = {}
        for i in range(count):
            target = self.uint(addresses+4*i)
            if not target:
                self.export_holes.add(i+ordinal_base)
                continue
            if rva <= target < rva+length:
                funcs[i+ordinal_base] = {"forwarder": self.cstring(target)}
            else:
                sec = self.sec(target,1,stored=False)
                funcs[i+ordinal_base] = {
                    "link_va": self.linkbase+target,
                    "slot_va": sec.slot_va+target-sec.rva,
                    "executable": bool(sec.flags&0x20000000),
                }
        syms = {}
        for i in range(nnames):
            name = self.cstring(self.uint(strings+4*i))
            ordinal = self.uint(ordinals+2*i,2)+ordinal_base
            require(ordinal in funcs and name and name not in syms,
                    f"{self.name}: invalid export name/ordinal")
            syms[name] = ordinal
        return funcs, syms

    def import_table(self):
        rva, length = self.dirs[1]
        if not rva and not length:
            return []
        require(20 <= length <= 20*256, f"{self.name}: import directory extent")
        imports = []
        modules = set()
        seen = set()
        for at in range(rva, rva+length-19, 20):
            orig, stamp, chain, label, iat = unpack("<5I", self.read(at,20))
            if not any((orig,stamp,chain,label,iat)):
                return imports
            lib = self.cstring(label).lower()
            require(lib and lib not in modules and orig and iat, f"{self.name}: import library descriptor {lib}")
            modules.add(lib)
            for i in range(65536):
                v = self.uint(orig+4*i)
                if not v:
                    break
                bound = self.uint(iat+4*i)
                require(iat+4*i not in seen, f"{self.name}: overlapping IAT")
                seen.add(iat+4*i)
                if v & 0x80000000:
                    require(v&0x7FFF0000==0, f"{self.name}: unsupported ordinal token")
                    name, ordinal = None, v&0xffff
                else:
                    name, ordinal = self.cstring(v+2), None
                imports.append((lib, name, ordinal, bound))
            else:
                raise ValueError(f"{self.name}: unterminated thunk")
        raise ValueError(f"{self.name}: unterminated descriptor table")


def modules_for(decoded, restored):
    data = pin(decoded/"addressed_image.bin", ROM)
    meta = json.loads(pin(decoded/"address_map.json", COVERAGE))
    require((meta["base"],meta["end"]-meta["base"],meta["sha256"]) ==
            (IMAGE_BASE,len(data),ROM), "ROM map extent")
    info = next(r for r in meta["rom_candidates"] if r["romhdr_va"]==ROMHDR)
    require(info["nummods"]==154 and len(info["modules"])==154, "ROMHDR table count")
    def at(a,n):
        p=a-IMAGE_BASE
        require(n>=0 and 0<=p<=len(data)-n, "ROM image range")
        return data[p:p+n]
    require(at(IMAGE_BASE+64,4)==b"ECEC" and
            int.from_bytes(at(IMAGE_BASE+68,4),"little")==ROMHDR, "ROM header signature")
    ordered = []
    inventory = {}
    module_names=set()
    section_count = 0
    for m in info["modules"]:
        idx=m["index"]
        name=m["name"]
        np,ep,op,load=unpack_from("<4I", data, BYTE_TABLE + 32*idx+16)
        require((np,ep,op,load)==(m["name_va"],m["e32_va"],m["o32_va"],m["load_va"]) and
                at(np,80).split(b"\0",1)[0].decode("ascii")==name and
                name==Path(name).name and name.lower() not in module_names,
                "ROM table name/pointer disagreement")
        module_names.add(name.lower())
        e32=at(ep,100)
        n=unpack_from("<H",e32)[0]
        found=set()
        sections=[]
        for j in range(n):
            vs,rva,ps,rom,slot,flag=unpack("<6I",at(op+24*j,24))
            fn=restored/name/f"section_{j}.bin"
            if not vs or not ps:
                require(not fn.exists(), f"{name}: unexpected empty-section content")
                payload=b""
            else:
                require(fn.is_file(),f"{name}: missing restored section")
                payload=fn.read_bytes()
                require(0<len(payload)<=vs, f"{name}: restored extent")
                found.add(fn.name)
                ordered.append(dict(module=name,section=j,runtime_va=slot,
                                    materialized_size=len(payload),sha256=dig(payload)))
            sections.append(Section(j,rva,vs,rom,slot,flag,payload))
            section_count+=1
        require({p.name for p in (restored/name).iterdir()}==found, f"{name}: unlisted restored files")
        # Do not parse any section structure unless the whole restored
        # manifest was independently validated (done immediately below).
        inventory[name.lower()] = (name,e32,sections)
    require({p.name.lower() for p in restored.iterdir()}==module_names, "unlisted modules")
    sha=dig(json.dumps(ordered,sort_keys=True,separators=(",",":")).encode())
    require(sha==RESTORE_MANIFEST and len(ordered)==674 and section_count==676,
            "restored section manifest mismatch")
    nfiles=unpack("<I",at(ROMHDR+0x30,4))[0]
    return {k:Module(*source) for k,source in inventory.items()}, {
        "image_sha256": ROM, "layout_sha256": COVERAGE,
        "restored_sections_manifest_sha256": sha,
        "rom_module_count":len(inventory), "rom_file_table_count":nfiles,
        "nonempty_sections":len(ordered), "section_descriptors":section_count,
    }


def resolve(modules, lib, name, ordinal, trail=()):
    symbol=(lib,name,ordinal)
    require(symbol not in trail and len(trail)<16, "export forwarding recursion")
    if lib not in modules:
        return None, "library_not_in_rom_module_table"
    mod=modules[lib]
    if name is not None:
        ordinal=mod.symbols.get(name)
    target=mod.exports.get(ordinal)
    if ordinal in mod.export_holes:
        return None,"zero_rva_in_rom_export_table"
    if target is None:
        return None,"export_not_in_rom_export_table"
    if "forwarder" in target:
        l,s=target["forwarder"].rsplit(".",1)
        l=l.lower()
        if l not in modules and l+".dll" in modules:
            l += ".dll"
        if s.startswith("#"):
            return resolve(modules,l,None,int(s[1:]),trail+(symbol,))
        return resolve(modules,l,s,None,trail+(symbol,))
    return target,None


def closure(start, edges):
    pending = deque(sorted(start))
    seen = set()
    while pending:
        a=pending.popleft()
        if a in seen:
            continue
        seen.add(a)
        pending.extend(sorted(edges.get(a,())))
    return sorted(seen)


def inventory(decoded,restored):
    modules, proof = modules_for(decoded,restored)
    kinds=Counter()
    edges={}
    rows=[]
    mismatched=[]
    targets=defaultdict(list)
    for key, mod in sorted(modules.items()):
        dep=defaultdict(Counter)
        for lib, name, ordinal, bound in mod.imports:
            out, reason=resolve(modules,lib,name,ordinal)
            if out:
                linked=bound==out["link_va"]
                slotted=bound==out["slot_va"]
                result=("both" if slotted else "link_va_only") if linked else (
                        "slot_va_only" if slotted else "bound_value_disagrees")
            else:
                result=reason
            kinds[result]+=1
            dep[lib][result]+=1
            if out is None or result=="bound_value_disagrees":
                mismatched.append(dict(consumer=mod.name,dependency=lib,
                    symbol=name if name is not None else f"#{ordinal}",disposition=result,
                    bound_address=f"0x{bound:08X}",
                    bound_equals_dependency_image_base=lib in modules and bound==modules[lib].linkbase))
        edges[key]=sorted(dep)
        targets[mod.linkbase].append(mod.name)
        rows.append(dict(module=mod.name,section_count=mod.count,executable_sections=mod.executable_count,
                         export_ordinal_count=len(mod.exports),export_name_count=len(mod.symbols),
                         export_holes=len(mod.export_holes),
                         link_base=f"0x{mod.linkbase:08X}",imports=len(mod.imports),
                         relocs_stripped=bool(mod.flags&1),
                         pe_fixup_directory_recorded=bool(mod.dirs[5][0] and mod.dirs[5][1]),
                         dependencies=[{"module":l,"bindings":dict(r)} for l,r in sorted(dep.items())]))
    watches={}
    for watch, roots in sorted(WATCH.items()):
        reachable=closure((n.lower() for n in roots),edges)
        require(all(n in modules for n in reachable), f"{watch}: missing transitive module")
        watches[watch]=dict(exact_roots=roots, closure=[modules[n].name for n in reachable],
                             closure_count=len(reachable),
                             import_entries=sum(len(modules[n].imports) for n in reachable),
                             mismatched_entries=sum(x["consumer"].lower() in reachable for x in mismatched),
                             direct_imports={n:[modules[m].name for m in edges[n.lower()]] for n in roots})
    return dict(schema="mf005-ce-rom-dependency-inventory-v1",base_commit=BASE, evidence=proof,
                execution_or_loader_attempted=False, release="NO_GO", modules=rows,
                import_counts=dict(kinds), mismatched=mismatched, watched=watches,
                duplicate_link_bases={f"0x{k:08X}":sorted(v) for k,v in sorted(targets.items()) if len(v)>1},
                ce_api_set_dispatch_inferred_from_imports=False,
                method="E32/O32; export name or ordinal matched to prebound IAT with separate link/O32 slot coordinates")


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("decoded",type=Path)
    p.add_argument("modules",type=Path)
    a=p.parse_args()
    print(json.dumps(inventory(a.decoded,a.modules),sort_keys=True,separators=(",",":")))

if __name__=="__main__":
    main()
