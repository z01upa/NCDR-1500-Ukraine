"""Execute exact GWES-to-DDI driver negotiation and the separate genuine COM entry.

Native DLL read-only bytes are overlaid only by observed native writes to
explicit data objects. A read-only export anchor identifies the standalone
DDI call; there is no loader result patch, service, window, or surface.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
from importlib.util import spec_from_file_location,module_from_spec
import json
from pathlib import Path
from struct import pack,unpack
import sys

BASE="bb77e78e59eed93179345b1d4cd2a11f5c69a387"
TREE="research/omega-native-open-blocker-001"
CALLBACK_LITERALS=(0x41c3c,0x41c44,0x41c50,0x41c58,0x41c5c,0x41c60,0x41c68,0x41c6c,0x41c74,0x41c30,0x41c34,0x41c48,0x41c54)
DDI_SLOTS=(0x969db4,0x969db8,0x969dc4,0x969dcc,0x969dd0,0x969dd4,0x969dd8,0x969ddc,0x969de0,0x969dac,0x969db0,0x969dbc,0x969dc8)
SLOT,LEN=0x15100000,108
APP=0x15110000
GUARD=b'\xc7\xa1\xed\x73'
OLD_VM="9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
OLD_INVENTORY="f5c767c6535fe25d06a06ef657e2bdc1a4b77c848e665514f1a81eac04d95120"

def need(ok,why):
    if not ok: raise ValueError(why)

def hx(raw): return sha256(raw).hexdigest()

def helper(repo,path,name,want):
    f=repo/TREE/path
    need(hx(f.read_bytes())==want,"wrong exact prior helper")
    s=spec_from_file_location(name,f);m=module_from_spec(s)
    sys.modules[name]=m;s.loader.exec_module(m)
    return m

def build(repo,decoded,modules):
    import pypcode
    need(pypcode.__version__=="3.3.3","unreviewed SH4 interpreter")
    vm=helper(repo,'one_road/s4_field_291.py','s4_field_291',OLD_VM)
    inv=helper(repo,'omega_absolute_005/rom_dependency_inventory.py','rom_dependency_inventory',OLD_INVENTORY)
    allmods,rom=inv.modules_for(decoded,modules)
    names=('gwes.exe','ddi.dll','coredll.dll','ole32.dll','gfx.dll','navigationrem.dll')
    mods={n:allmods[n] for n in names}
    regs=[(m.linkbase+s.rva,m,s) for m in mods.values() for s in m.sections if s.size]
    class Cold(vm.VM):
        def __init__(self):
            super().__init__(b'')
            self.permitted_data={}
            self.native_writes=[]
            self.record=False
        def put(self,a,b):
            for lo,mod,sec in regs:
                if a<lo+sec.size and lo<a+len(b):
                    need(sec.flags&0x80000000 and a in self.permitted_data and self.permitted_data[a]==len(b),
                         f"mapped module write not reviewed {a:08x}/{len(b)} at {self.pc:08x}")
                    if self.record:
                        self.native_writes.append((self.pc,a,int.from_bytes(b,'little')))
                    break
            return super().put(a,b)
        def read(self,a,n):
            for lo,mod,sec in regs:
                if lo<=a and a+n<=lo+sec.size:
                    raw=mod.read(a-mod.linkbase,n)
                    if sec.flags&0x80000000:
                        return bytes(self.mem.get(a+i,b) for i,b in enumerate(raw))
                    return raw
            return super().read(a,n)
    return mods,rom,vm.STACK,Cold

def exp(m,k):
    return m.exports[m.symbols[k]]['link_va']

def run(repo,decoded,modules):
    mods,rom,stack,VM=build(repo,decoded,modules)
    ddi,g,nav,o,gfx=(mods[n] for n in ('ddi.dll','gwes.exe','navigationrem.dll','ole32.dll','gfx.dll'))
    u=lambda mod,a:mod.uint(a-mod.linkbase)
    callback_values=[u(g,a) for a in CALLBACK_LITERALS]
    destinations=[u(ddi,a) for a in DDI_SLOTS]
    dd,enable_args,after=exp(ddi,'DrvEnableDriver'),0x41b9a,0x41bf8
    version=u(g,0x41c28)
    need(version==u(ddi,0x969da8)==0x20001 and dd==0x962160 and len(set(destinations))==13,
         "different stock driver call shape")
    need(all(g.sec(a-g.linkbase,2).flags&0x20000000 for a in callback_values),
         "non-executable callback target")
    table=u(ddi,0x969dc0)
    table_bytes=ddi.read(table-ddi.linkbase,LEN)
    funcs=unpack('<27I',table_bytes)
    need(len([a for a in funcs if a])==24 and
         all(ddi.sec(a-ddi.linkbase,2).flags&0x20000000 for a in funcs if a),
         "DDI source table not executable")

    def prep(v):
        # r14+20 points to the real caller's opaque return storage. DrvEnable
        # writes the returned table to offset +38. Neither is a live handle.
        v.put(APP,bytes(0x200))
        v.put(APP+0x20,pack('<I',SLOT-0x38))
        v.put(SLOT-4,GUARD + bytes([0xa5])*LEN + GUARD)
        v.permitted_data=dict.fromkeys(destinations,4)
        v.record=True
    a=VM()
    a.run(b'',entry=enable_args,stop_at=after,allowed=(enable_args,after),allowed_extra=((dd,dd+0x12),(0x969d18,0x969da4)),
          abi={'r13':dd,'r14':APP},setup=prep,budget=400,output_size=0)
    observed=a.read(SLOT,LEN)
    cbs=tuple(unpack('<13I',a.read(stack+0x40,52)))
    need(cbs==tuple(callback_values) and observed==table_bytes and a.regs()['r0']==1,
         "stock GWES/DrvEnable did not reproduce ABI")
    need(tuple((x,y) for pc,x,y in a.native_writes)==tuple(zip(destinations,callback_values)),
         "callback installation not produced by native DrvEnable")
    need(a.read(SLOT-4,4)==a.read(SLOT+LEN,4)==GUARD,"stock DDI wrote outside return extent")

    negative=[]
    for ver,cb in ((version^1,LEN),(version,LEN-4)):
        q=VM()
        def bad(v):
            prep(v);v.put(APP+0x180,pack('<13I',*cbs))
        q.run(b'',entry=dd,allowed=(dd,dd+0x12),allowed_extra=((0x969d18,0x969da4),),
              abi=dict(r4=ver,r5=cb,r6=SLOT,r7=APP+0x180),setup=bad,budget=400,output_size=0)
        need(q.regs()['r0']==0 and q.read(SLOT,LEN)==bytes([0xa5])*LEN and
             len(q.native_writes)==13,"stock bad-width/version contrast")
        negative.append(dict(version=ver,extent=cb,status=0,callback_writes_before_validation=13,
                             untouched_return_table=True,steps=q.steps))

    # Continue the same real GWES->DDI run through the table function that
    # GWES itself calls (null optional device mode profile): no table replay.
    b=VM()
    b.permitted_data={}
    bstop=None
    def continued(v):
        prep(v)
        # This field stores the driver mode object only after allocation; do
        # not create that object. Executable modules are immutable.
    try:
        b.run(b'',entry=enable_args,allowed=(enable_args,0x41c16),
              allowed_extra=((0x961000,0x970347),(0x1fa1000,0x1fe0fff)),
              abi={'r13':dd,'r14':APP,'r9':0,'r12':0x7b},setup=continued,budget=1800,output_size=0)
    except ValueError as exc: bstop=str(exc)
    need(bstop=="unmapped operand 00005808/4 at 01fa9a04" and b.read(SLOT,LEN)==table_bytes and b.steps>a.steps,
         "unexpected mode path with no device")
    need(funcs[17]==0x96a504,"GWES callback role was misread")

    # Independently execute the real COM API at OLE entry using the exact
    # NavigationRem CLSID, IID, CLSCTX and a caller-owned out pointer.
    co=exp(o,'CoCreateInstance')
    iid,clsid=u(nav,0x101c3e8),u(nav,0x101c404)
    core=mods['coredll.dll']; reg=exp(core,'RegOpenKeyExW')
    found=[]
    class RegistryIngress(VM):
        def read(one,a,n):
            if one.pc==a==reg and n==2:
                state=one.regs()
                raw=bytearray()
                for i in range(120):
                    c=super().read(state['r5']+i*2,2)
                    if c==b'\x00\x00':break
                    raw.extend(c)
                else:raise ValueError("wide key not terminated")
                found.append(dict(key=raw.decode('utf-16le'),root=hex(state['r4']),call_return=hex(state['PR'])))
            return super().read(a,n)
    ne=RegistryIngress()
    def com_args(v):
        v.put(APP,bytes(4));v.put(stack+16,pack('<I',APP))
    cstop=None
    try:
        ne.run(b'',entry=co,allowed=(0x1e81000,0x1e9f7a4),
               allowed_extra=((0x1fa1000,0x1fe0fff),),
               abi={'r4':clsid,'r5':0,'r6':1,'r7':iid},setup=com_args,budget=1800,output_size=0)
    except ValueError as exc: cstop=str(exc)
    need(cstop=="external control transfer ffffd5d3" and ne.pc==reg+2 and len(found)==1 and ne.read(APP,4)==bytes(4),"cold COM created an unexpected live object")
    need(u(nav,0x101c3e0)==0x10d8e0c and u(nav,0x101c3f0)==0x10d8e18 and
         a.read(0x10d8e0c,4)==a.read(0x10d8e18,4)==bytes(4),
         "stock cold surface slots did not remain missing")
    return dict(schema="mf9-native-graphics-driver-handshake-v1",base=BASE,rom_sha256=rom,
      exact_mapped_text_sha256={n:hx(m.sections[0].data) for n,m in mods.items()},
      actual_gwes_ddi=dict(stock_call="0x41bf4",stock_entry=hex(dd),post_return_pc=hex(after),input_version=hex(version),
          returned_status=1, returned_executable_slots=24,unused_slots=3,abi_bytes=LEN,exact_table_sha256=hx(observed),
          actual_callback_write_pcs=[hex(pc) for pc,_,_ in a.native_writes],callback_destinations=list(map(hex,destinations)),
          actual_callback_targets=list(map(hex,cbs)),steps=a.steps,expected_return_buffer_guards_untouched=True,
          output_entries=list(map(hex,funcs))),
      driver_mode_continuation=dict(continuous_same_gwes_drv_enable_chain=True,stock_state_seeded=False,
          first_mode_dispatch="0x41c08",actual_mode_entry=hex(funcs[17]),steps=b.steps,last_pc=hex(b.pc),stop=bstop),
      separate_stock_ole_call=dict(genuine_entry=hex(co),atlas_original_class_inputs=list(map(hex,(clsid,iid))),
          steps=ne.steps,last_pc=hex(ne.pc),stop=cstop,real_object_created=False,
          actual_registry_ingress=dict(entry=hex(reg),symbol="RegOpenKeyExW",ordinal=core.symbols["RegOpenKeyExW"],**found[0])),
      negative=negative,stock_surface_publication_sites=["0x101c364","0x101c36a"],
      graphics_object_created=False,registered_ddrw=False,native_surface=False,native_atlas_frame=False,
      no_firmware_patch=True,no_service_responses_supplied=True,no_ddi_caps_relabelled_as_display=True,
      status="BLOCKER 001 / NO_GO")

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','decoded','modules'): p.add_argument(n,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
