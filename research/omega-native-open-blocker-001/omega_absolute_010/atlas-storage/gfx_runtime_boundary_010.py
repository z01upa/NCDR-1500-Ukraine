"""Live-status boundary only: true GFX startup and true DDRW registration prefix.

All modules and imports come from validated original ROM. The detached
loader reason calls use a null module argument; no CE loader handle, service
or graphics state is fabricated. No claim of complete initialization.
"""
from __future__ import annotations

import argparse
from importlib import import_module
import json
from pathlib import Path
import struct
import sys

from atlas_pipeline_010 import BASE, STATUS, hx, need, pinned_repo, EXPECTED_ROM

APP = 0x15140000
SENTINEL_OUTPUT = b"\x5a"*4
TEXT = 0x20000000
WRITABLE = 0x80000000
GFX_FACTORY_SLOT = 0x139F6D8

def run(repo,decoded,modules):
    root=pinned_repo(repo)
    sys.path.insert(0,str(root/"omega_absolute_009/atlas"))
    from native_graphics_init_mf9 import helper, OLD_VM, OLD_INVENTORY
    local=helper(repo,"one_road/s4_field_291.py","s4_field_291",OLD_VM)
    inventory=helper(repo,"omega_absolute_005/rom_dependency_inventory.py",
                     "rom_dependency_inventory",OLD_INVENTORY)
    roms,receipt=inventory.modules_for(decoded,modules)
    need(receipt["image_sha256"]==EXPECTED_ROM and import_module("pypcode").__version__=="3.3.3","ROM/VM revision")
    names=("gfx.dll","mfcce212.dll","coredll.dll","ddstub.dll","navigationrem.dll")
    g,m,c,d,n=(roms[name] for name in names)
    mapped=[(lib.linkbase+s.rva,lib,s) for lib in (g,m,c,d,n) for s in lib.sections if s.size]
    allowed=tuple((start,start+len(s.data)-2) for start,lib,s in mapped if s.flags&TEXT and len(s.data)>=2)
    class ReadOnlyText(local.VM):
        def __init__(self):
            super().__init__(b"")
            self.stores=[]
            self.executed=set()
        def read(self,a,size):
            for start,lib,s in mapped:
                if start<=a and a+size<=start+s.size:
                    if a==self.pc and size==2:
                        self.executed.add(a)
                    data=lib.read(a-lib.linkbase,size)
                    return bytes(self.mem.get(a+i,b) for i,b in enumerate(data)) if s.flags&WRITABLE else data
            return super().read(a,size)
        def put(self,a,data):
            for start,lib,s in mapped:
                if a<start+s.size and start<a+len(data):
                    need(start<=a and a+len(data)<=start+s.size and s.flags&WRITABLE,"would write immutable DLL range")
                    self.stores.append(dict(pc=hex(self.pc),address=hex(a),bytes=len(data),module=lib.name,
                                            value=int.from_bytes(data,"little")))
            super().put(a,data)
    def source_addr(lib,sym):
        return lib.exports[lib.symbols[sym]]["link_va"]
    def trial(at,args,expected_stop):
        v=ReadOnlyText()
        def prep(v):
            v.put(APP,SENTINEL_OUTPUT)
        reason=None
        try:
            v.run(b"",entry=at,allowed=allowed[0],allowed_extra=allowed[1:],
                  setup=prep,abi=args,budget=3000,output_size=0)
        except ValueError as e:
            reason=str(e)
        need(reason==expected_stop and v.read(APP,4)==SENTINEL_OUTPUT,"changed native boundary or scratch out-param")
        return v,dict(entry=hex(at),last=hex(v.pc),stop=reason,steps=v.steps,native_module_writes=v.stores,
                      only_explicit_process_reason_no_module_handle=True)
    def attach(lib,reason,stop):
        return trial(lib.linkbase+lib.entry,dict(r4=0,r5=reason,r6=0),stop)
    actual_cls=n.uint(0x101C404-n.linkbase)
    actual_iid=g.uint(0x1371298-g.linkbase)
    need(g.read(actual_iid-g.linkbase,16)==bytes.fromhex("0100000000000000c000000000000046"),
         "not original IClassFactory IID")
    class_entry=source_addr(g,"DllGetClassObject")
    getcls,cls=trial(class_entry,dict(r4=actual_cls,r5=actual_iid,r6=APP),
                     "unmapped operand 00000000/4 at 01371134")
    need(g.uint(0x137129C-g.linkbase)==GFX_FACTORY_SLOT and getcls.read(GFX_FACTORY_SLOT,4)==bytes(4),
         "not the original uninitialized GFX factory slot")
    gfx,ga=attach(g,1,"external control transfer fffffde3")
    tls=source_addr(c,"TlsCall")
    mfc=m.exports[679]["link_va"]
    need(("mfcce212.dll",None,679,mfc) in g.imports
         and ("coredll.dll",None,c.symbols["TlsCall"],tls) in m.imports
         and gfx.pc==tls+2 and {mfc,tls}<=gfx.executed
         and len(gfx.stores)==7 and all(s["module"].lower()=="mfcce212.dll" for s in gfx.stores)
         and gfx.read(GFX_FACTORY_SLOT,4)==bytes(4),
         "actual MFC/TLS precondition changed")
    gneg,gn=attach(g,2,None)
    need(gneg.regs()["r0"]==1 and not gneg.stores and tls not in gneg.executed,
         "thread attach branch did not distinguish process startup")
    server,dd=attach(d,1,"external control transfer fffffdfd")
    create,register=map(lambda k:source_addr(c,k),("CreateAPISet","RegisterAPISet"))
    r=server.regs()
    name=server.read(r["r4"],5)
    need(server.pc==create+2 and name==b"DDRW\0" and r["r5"]==140 and register not in server.executed,
         "not original DDRW registration prefix")
    dispatch=server.read(r["r6"],4*r["r5"])
    signature=server.read(r["r7"],4*r["r5"])
    entries=struct.unpack("<140I",dispatch)
    need(entries[132]==0x1C62F48
         and all(d.sec(a-d.linkbase,2).flags&TEXT for a in entries),
         "invalid DDRW dispatch provenance")
    neg,dn=attach(d,2,None)
    need(neg.regs()["r0"]==1 and create not in neg.executed and not neg.stores,
         "thread attach should not create/register a service")
    ga.update(mfc_import_ordinal=679,mfc_entry=hex(mfc),tls_export_ordinal=c.symbols["TlsCall"],
              tls_entry=hex(tls),observed_r3_selector=gfx.regs()["r3"],
              unchanged_factory_slot=hex(GFX_FACTORY_SLOT),factory_slot_is_null=True)
    gn.update(status=1,process_init_reached=False,tls_entered=False)
    cls.update(actual_original_clsid_sha256=hx(n.read(actual_cls-n.linkbase,16)),
               actual_original_iid_sha256=hx(g.read(actual_iid-g.linkbase,16)),
               stock_factory_slot=hex(GFX_FACTORY_SLOT),output_pointer_unwritten=True)
    dd.update(createapiset_entry=hex(create),registerapiset_entry=hex(register),service_name="DDRW",
              methods=140,all_dispatch_targets_in_unchanged_ddstub_code=True,
              inspected_dispatch_sha256=hx(dispatch),inspected_signature_sha256=hx(signature),
              adapter_132=hex(entries[132]),createapiset_returned_handle=False,
              registerapiset_executed=False)
    dn.update(status=1,createapiset_entered=False)
    return dict(schema="omega010-stock-gfx-tls-ddrw-boundaries-v1",base=BASE,status=STATUS,
                addressed_rom=receipt,original_executable_sections_sha256={
                    key:[hx(s.data) for s in roms[key].sections if s.flags&TEXT]
                    for key in names},gfx_process_attach=ga,gfx_thread_reason_negative=gn,
                gfx_direct_factory=cls,ddstub_process_attach=dd,ddstub_thread_reason_negative=dn,
                live_context=False,live_com=False,native_surface=False,actual_atlas_frame=False,
                no_kdata_or_tls_seed=True,gate_promotions=[])

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for label in ("repo","decoded","modules"):
        p.add_argument(label,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
