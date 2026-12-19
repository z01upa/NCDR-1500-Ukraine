"""Detached Windows CE ABI components, not a live OS, dispatcher or mount.

Carry genuine NK ROM metadata into authentic FILESYS local selection. In
parallel trace early NK boot producers in bounded scratch, never provide an
OEM device reply, thread/process identity, allocator result, or handle.
"""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
from importlib.metadata import version

BASE = 'bb77e78e59eed93179345b1d4cd2a11f5c69a387'
ROM_SHA = 'ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906'
MAP_SHA = 'e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738'
VMSHA = '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
LIFESHA = 'b8843cd0b354fa57417512409454134ddf9bb3668d8d45eff6e3a0cd55b8fe93'
DECSHA = '90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b'
INIT_SHA = '8b771b431dcb6a25769bb2fdec43c2805a2448d97ea91c92c4f9c623bc318b1f'
HDR = 0x8D2F66CC
STACK = 0x12001000
QUERY = 0x10200010
META = 0x10200410
RECORD = 0x10200810
ROMSTACK_META = STACK + 16
PRIMARY = 0x8C1F15DC
INI = 0x8C2048EC
LOCK = 0x8D4FA820
PROTECT = 0x8C201C04
NLS_SLOT = 0x1FE10EC
KDATA = 0x8D4F1800
SECTION_INIT = 0x8C201BE0


class Boundary(Exception):
    def __init__(self, pc, address, size):
        self.pc, self.address, self.size = pc, address, size


def sha(b):
    return hashlib.sha256(b).hexdigest()


def hx(n):
    return f'0x{n:08x}'


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pin(path, digest):
    raw = path.read_bytes()
    require(sha(raw) == digest, f'input identity mismatch: {path.name}')
    return raw


def word(mem, address):
    return struct.unpack('<I', mem(address, 4))[0]


def scope(map_spans, addr, n):
    return any(lo <= addr <= addr + n <= hi for lo, hi in map_spans)


def choose_path(name):
    require(isinstance(name, str) and 0 < len(name) <= 63 and all(
        0x21 <= ord(c) <= 0x7e and c not in '/\\:' for c in name), 'basename only')
    return (name + '\0').encode('utf-16le')


def meta_oracle(raw, name):
    attr, low, high, length, _, _, _ = struct.unpack('<7I', raw)
    ft = low | high << 32
    return (struct.pack('<I3Q3I', attr | 0x40, ft, ft, ft, 0, length, 0) +
            choose_path(name)).ljust(300, b'\0')


def boot_static(nk, f, co, cexp):
    slots = [('VirtualAlloc', 3, 0x8C2020A8), ('CreateAPISet', 2, 0x8C1F92D4),
             ('InitializeCriticalSection', 78, 0x8C1FE568)]
    # No assumption that a public ordinal equals the kernel method index.
    result = {}
    for name, slot, expected in slots:
        ordno, addr = cexp[name]
        if name == 'InitializeCriticalSection':
            token = co.u(0x1FA99CC, 2)
        else:
            require([co.u(addr + o, 2) for o in (0, 2, 4)] == [0x9001, 0x402B, 0x0009],
                    name + ' public thunk layout')
            token = co.u(addr + 6, 2)
        require((0xFE01-token)//2 == slot, name + ' slot')
        reached = nk.u(PRIMARY + 4*slot)
        require(reached == expected, name + ' backend')
        result[name] = dict(ordinal=ordno, exported=hx(addr), table_index=slot, backend=hx(reached))
    require((nk.lit(0x8C1F7056),nk.lit(0x8C1F7058),nk.lit(0x8C201BE8)) ==
            (SECTION_INIT,LOCK,0x8C1FE568), 'shared lock producer')
    require((nk.lit(0x8C2020EC),nk.lit(0x8C2020F0),nk.lit(0x8C203132)) ==
            (PROTECT,LOCK,LOCK), 'same lock in ROM and VM consumers')
    require(nk.lit(0x8C1F5206)==0x8C1F6F34 and nk.lit(0x8C1F6F78)==0x8C2018BC and
            nk.lit(0x8C1F6F7E)==0x8C2019C4 and nk.lit(0x8C201A28)==0x8C1FCB20 and
            nk.lit(0x8C1FCB26)==0x8C1F6FD4 and nk.lit(0x8C1FCC0A)==0x8C1FD888 and
            nk.lit(0x8C1FD904)==0x8C1FCE64, 'boot sequence anchors')
    require(nk.lit(0x8C2018CC)==0x8D4FBA40 and nk.u(0x8C2018E8,2)==0x2852 and
            nk.lit(0x8C1F8CF6)==0x8C20E250 and nk.u(0x8C20E25A,2)==0xE114 and
            nk.u(0x8C20E2BC,2)==0x5B90, 'initial process record/allocator path')
    require((nk.lit(0x8C1F7696),nk.lit(0x8C1F6F72),nk.lit(0x8C20AFF0),nk.lit(0x8C20AFF6))==
            (0x8C204A48,0x8C20AF30,0x8D4F8E84,0x8D4F8E8C) and
            (nk.u(0x8C20AFF2,2),nk.u(0x8C20AFF8,2))==(0x2312,0x2212), 'arena initialization anchors')
    require(nk.u(0x8C1F5448,2)==0x1602 and nk.lit(0x8C1F5440)==KDATA, 'current ID producer')
    return {
        'public_thunks':result,
        'kernel_cold_order_static': [
            {'from':'0x8c1f520a','to':'0x8c1f6f34','meaning':'initial dispatcher/process constructors'},
            {'from':'0x8c1f6f7a','to':'0x8c2018bc','meaning':'first process record and object allocation'},
            {'from':'0x8c1f6f80','to':'0x8c2019c4','meaning':'initial worker setup, with routine pointer passed onward'},
            {'from':'0x8c201a28','to':'0x8c1fcb20','meaning':'first worker routine address, not a direct JSR'},
            {'from':'0x8c1fcb28','to':'0x8c1f6fd4','meaning':'boot synchronization object constructors'},
            {'from':'0x8c1f705a','to':'0x8c201be0','meaning':'shared buffer/virtual allocator lock constructor'},
            {'from':'0x8c1fcc0c','to':'0x8c1fbd3c','meaning':'spawn worker whose entry is 0x8c1fd888'},
            {'from':'0x8c1fd906','to':'0x8c1fbd3c','meaning':'proposed FILESYS worker entry 0x8c1fce64'}
        ],
        'arena_bounds_static':{'memory_layout_stage':'0x8c204a48','page_arena_constructor':'0x8c20af30',
             'cursor_store_pc':'0x8c20aff2','limit_store_pc':'0x8c20aff8','storage':'0x8d4f8e84/0x8d4f8e8c'},
        'lock_constructor':'0x8c201be0',
        'lock_address':hx(LOCK),
        'shared_lock_consumer_addresses':['0x8c2020f8','0x8c203136'],
        'current_tid_writer':'0x8c1f5448',
        'current_tid_kernel_word':hx(KDATA+8),
        'current_tid_client_word':'0x00005808'
    }


def runner(vm, rom, nk, f, co):
    class V(vm['VM']):
        def __init__(self, writable=(), read_input=()):
            super().__init__(b'')
            self.writable = tuple(writable) + ((STACK-0x1000,STACK+0x400),)
            self.read_input = tuple(read_input)
            self.pcs = []
            self.audit = []
            self.alias = False
        def _prepare_run(self, row, entry, abi, setup, output_size):
            require(not row and setup is None and not output_size, 'not a ROM patcher or mock')
            self.steps = 0
            self.pcs = []
            self.audit = []
            # Only the specified local function's ABI operands. Deliberately
            # no process value, kernel API result, TID or outside device state.
            self.reg.clear()
            self.unique.clear()
            for k,v in dict(abi or {},r15=STACK,PR=vm['SENTINEL']).items():
                self.set(self.ctx.registers[k],v)
            return entry
        def read(self, a, n):
            if a == self.pc and n == 2:
                self.pcs.append(a)
            if scope(((f.start, f.start+len(f.text)), (co.start,co.start+len(co.text))),a,n):
                return (f if a < co.start else co).read(a,n)
            if (a,n) in ((0x2A038,4),(0x2A014,4)):
                return f.read(a,n)
            if (a,n) == (NLS_SLOT,4):
                # O32 loader-image data, not an invented NLS initialization.
                # Explicitly characterize this as cold COREDLL fallback.
                b = co.read(a,n)
                require(b == bytes(n), 'cold loader NLS pointer')
                self.audit.append((self.pc,a,n))
                return b
            if self.alias and 0x5B80 <= a <= a+n <= 0x5C00:
                # Narrow observational projection of bytes actually written by
                # 8c1f7678. Does not generalize to thread/KData values or MMU.
                backing = KDATA + a - 0x5800
                require(all(backing+i in self.mem for i in range(n)),'uncopied native helper byte')
                return super().read(backing,n)
            if all(a+i in self.mem for i in range(n)):
                return super().read(a,n)
            if rom.base <= a and a+n <= rom.meta["end"]:
                try:
                    return rom.read(a,n)
                except ValueError:
                    pass
            raise Boundary(self.pc,a,n)
        def put(self,a,b):
            require(scope(self.writable,a,len(b)),f'native attempted out-of-profile write at {hx(self.pc)}')
            super().put(a,b)
    return V


def stopped(p, entry, abi, spans, cut=None, budget=5000):
    try:
        p.run(b'',entry=entry,abi=abi,output_size=0,allowed=spans[0],allowed_extra=spans[1:],
              budget=budget,**({} if cut is None else dict(stop_at=cut)))
    except Boundary as e:
        return dict(pc=hx(e.pc),missing_read=hx(e.address),bytes=e.size,
                    kind='instruction_fetch' if e.pc==e.address and e.size==2 else 'data_read')
    return None


def control_paths(rom, toc, f, co, cexp, V):
    for slot,name,expect in [(0x2A038,'wcslen',(63,0x1FC557C)),
                              (0x2A014,'_wcsnicmp',(229,0x1FB0370))]:
        require(cexp[name]==expect and f.import_at(slot,('coredll.dll',name,expect),expect[1])==expect[1],
                'FILESYS comparator import')
    table = HDR + 84 + 32 * toc['nummods']
    def live_metadata(index, name):
        address = table+28*index
        original = rom.read(address,28)
        np = struct.unpack_from('<I',original,20)[0]
        require(rom.read(np,len(name)+1)==name.encode()+b'\0','original name')
        p = V(writable=((META-8,META+308),))
        p.put(META-8,b'\xa5'*8 + bytes(300) + b'\x5a'*8)
        miss = stopped(p,0x8C20AB08,{'r4':2,'r5':META,'r6':index},
                       ((0x8C20AB08,0x8C20AC68),(0x8C20A888,0x8C20A8AC)))
        output = p.read(META,300)
        require(miss is None and p.regs()['r0']==1 and output==meta_oracle(original,name) and
                p.read(META-8,8)==b'\xa5'*8 and p.read(META+300,8)==b'\x5a'*8,'native metadata/read guards')
        return output, p.steps
    names = [(4,'LK841_17.fnt'),(2,'default.fdf')]
    cases = {}
    for index,name in names:
        raw,steps = live_metadata(index,name)
        for query in (name, name.swapcase(),name+'1',name[:-1],name[:-1]+'z'):
            b = choose_path(query)
            p = V(writable=((QUERY-8,QUERY+140),(RECORD-8,RECORD+40)))
            guards = b'\x5a'*40
            p.put(RECORD-8,guards)
            p.put(QUERY,b)
            p.put(ROMSTACK_META,raw)
            # The starting PC is after GetRomFileInfo on an expressly detached
            # local input boundary. Its bytes came from actual NK above; we do
            # not call/hook the unavailable cross-process syscall or seed r0.
            eq = query.lower()==name.lower()
            cut = 0x121D6 if eq else 0x12192
            miss=stopped(p,0x121A2,{'r8':RECORD,'r11':QUERY,'r10':len(query),'r9':index},
                         ((0x121A2,0x121D2),(0x117F0,0x11816),(0x1FC557C,0x1FC5590),
                          (0x1FB0370,0x1FB03C0),(0x1FADFE8,0x1FAE022)),cut)
            out = p.read(RECORD-8,40)
            expected = (guards[:20]+struct.pack('<HH',33,index)+guards[24:] if eq else guards)
            require(miss is None and out==expected,'native selector result/guard')
            require(0x1FC557C in p.pcs and (0x1FB0370 in p.pcs)==(len(query)==len(name)),
                    'native length guard/compare')
            require((bool(p.audit))==(len(query)==len(name)), 'cold casefold provenance')
            cases[f'{index}:{query}'] = dict(matched=eq, steps=p.steps,
                         type_ordinal_pair=[33,index] if eq else None,
                         next_stock_enumeration_index=p.regs()['r9'] if not eq else None,
                         loader_cold_nls_reads=len(p.audit), output_sha256=sha(out),
                         native_metadata_sha256=sha(raw), nk_metadata_steps=steps)
            require(eq or p.regs()['r9']==index+1,'negative increments only next local enumeration index')
    return {'scope':'detached native NK metadata then unmodified FILESYS local selector and COREDLL leaves',
            'storage_descriptor_offsets':{'type':12,'ordinal':14},'cases':cases,
            'operands':'ASCII basename and its character count, not a full CreateFileW path',
            'nls_context':'original O32 initial loader data; no live locale setup',
            'hooked_exports':False,'file_handle_observed':False}


def boot_cases(rom,nk,V):
    cp = word(rom.read,HDR+36)
    src,dst,stored,initial=struct.unpack('<4I',rom.read(cp,16))
    require((src,dst,stored,initial)==(0x8C2173C0,0x8D4F1C00,737,49124),'ROMHDR initializer descriptor')
    ram=((dst,dst+initial),(0x8D4F1B30,0x8D4F1B34))
    def after_init():
        p=V(ram)
        missing=stopped(p,INI,{'r4':HDR},((INI,0x8C204954),(0x8C2157E8,0x8C2159AE),
                                                          (0x8C2159B0,0x8C215AD6)),budget=140000)
        require(missing is None and sha(p.read(dst,initial))==INIT_SHA,'native init RAM')
        return p
    # True following stock call to a board-dependent routine, after the same
    # original caller executed ROMHDR init. Do not guess RAM debug parameter.
    p=V(ram)
    # Start at instruction that loads exact ROMHDR args; the call returns to
    # its actual caller, which next enters the external-board dependency.
    board=stopped(p,0x8C1F7638,{},((0x8C1F7638,0x8C1F7644),(INI,0x8C204954),
                      (0x8C2157E8,0x8C2159AE),(0x8C2159B0,0x8C215AD6),(0x8C1F494C,0x8C1F49D0),(0x8C1F3EB8,0x8C1F3ED0)),budget=140000)
    require(board==dict(pc='0x8c1f3ed0',missing_read='0xff000010',bytes=4,kind='data_read') and
            sha(p.read(dst,initial))==INIT_SHA,'native original caller state')
    orig=dict(entry='0x8c1f7638',reached_rom_init=True, steps=p.steps,boundary=board)
    def try_alloc(prepared, entry):
        p=after_init() if prepared else V(ram)
        miss=stopped(p,entry,{},((0x8C1FD8F4,0x8C1FD908),(0x8C1FBD3C,0x8C1FBD5A),(0x8C2020A8,0x8C2020F8),
                                (0x8C1F8278,0x8C1F8336),(0x8C201C04,0x8C201C14)))
        require(miss==dict(pc='0x8c201c10' if prepared else '0x8c1fbd5a',
                           missing_read='0x00005808' if prepared else '0x8d4fba4c',bytes=4,kind='data_read')
                and (0x8c2020a8 in p.pcs)==prepared,'allocator boundary changed')
        return dict(entry=hx(entry),reached_real_allocator=0x8c2020a8 in p.pcs,
                    attempted_process_or_thread_creation=False,boundary=miss,steps=p.steps)
    a={('after_native_init_' if ready else 'without_init_')+kind:try_alloc(ready,entry) for ready in (False,True)
       for kind,entry in [('early_worker',0x8C1FD8F4),('filesys_worker',0x8C1FD900)]}
    # Select actual boot call to initializer of this shared lock, not an
    # arbitrary 16-byte memory value. No real lock-handle return is expected.
    p=after_init()
    lock_cut = stopped(p,0x8C1F7056,{},
               ((0x8C1F7056,0x8C1F705C),(SECTION_INIT,0x8C201BF2),(0x8C1FE568,0x8C1FE680),(0x8C20E250,0x8C20E266),(0x5B90,0x5B90)))
    require(lock_cut==dict(pc='0x00005b90',missing_read='0x00005b90',bytes=2,kind='instruction_fetch') and
            0x8c201bf4 not in p.pcs,'no helper mapping or system handle expected')
    without_alias = dict(cold_zero_bytes_and_object_handle_are_distinct=True,
                    entry='0x8c1f7056',reached_primary_slot78_backend=0x8c1fe568 in p.pcs,
                    lock_handle_store_reached=0x8c201bf4 in p.pcs,boundary=lock_cut,steps=p.steps)
    # Independent validation of origin of the 0x5B90 helper itself, executing
    # the exact native relocation call from 8c1f7670. Exporting those bytes
    # through the statically mapped alias is NOT a real MMU or live kernel.
    p=after_init()
    p.writable+=((KDATA+0x380,KDATA+0x400),)
    require(nk.lit(0x8C1F75FC)==KDATA and nk.lit(0x8C1F7674)==0x8C1F5980 and
            nk.lit(0x8C1F7676)==0x8C1F5A00,'helper copy call ABI')
    end=stopped(p,0x8C1F766C,{'r8':KDATA},((0x8C1F766C,0x8C1F767A),(0x8C2157E8,0x8C2159AE)),0x8C1F767C)
    copied=p.read(KDATA+0x380,128)
    require(end is None and copied==rom.read(0x8C1F5980,128),'genuine native helper relocation')
    copy_steps=p.steps
    p.alias=True
    space_cut=0x8C20B224
    def allocator_cut(v, entry, spans):
        early=stopped(v,entry,{},(*spans,(0x8C20E250,0x8C20E28A),
                                (0x5B90,0x5BAC),(0x8C20B210,space_cut)),space_cut)
        require(early is None and 0x5B90 in v.pcs and v.pcs[-1]==0x8C20B222 and
                (v.regs()['r10'],v.regs()['r12'])==(0x8D4F8E84,0x8D4F8E8C),
                'stock arena allocator boundary')
        vals=[word(v.read,x) for x in (0x8D4F8E84,0x8D4F8E8C)]
        require(vals==[0,0],'expected ROMHDR-only arena, no allocation attempt')
        return dict(pc=hx(space_cut),kind='prerequisite_stop_before_allocator_reads',
                    arena_cursor_and_limit=[hx(0x8D4F8E84),hx(0x8D4F8E8C)],
                    values_after_copy_only=vals,
                    following_allocation_attempted=False)
    lock_cut=allocator_cut(p,0x8C1F7056,((0x8C1F7056,0x8C1F705C),(SECTION_INIT,0x8C201BF2),
                                        (0x8C1FE568,0x8C1FE680)))
    with_alias=dict(entry='0x8c1f7056',executed_low_kdata_helper=0x5B90 in p.pcs,
                    lock_handle_store_reached=0x8c201bf4 in p.pcs,boundary=lock_cut,steps=p.steps)
    p=after_init()
    p.writable+=((KDATA+0x380,KDATA+0x400),(KDATA+0x90,KDATA+0x94))
    require(stopped(p,0x8C1F766C,{'r8':KDATA},((0x8C1F766C,0x8C1F767A),
                (0x8C2157E8,0x8C2159AE)),0x8C1F767C) is None and
            p.read(KDATA+0x380,128)==copied,'independent first-process helper copy')
    p.alias=True
    creation_cut=allocator_cut(p,0x8C2018BC,((0x8C2018BC,0x8C2018E6),(0x8C1F8CE4,0x8C1F8CF8)))
    require(word(p.read,KDATA+0x90)==0x8D4FBA40 and word(p.read,0x8D4FBA54)==1,
            'stock first process static record publication')
    first_proc=dict(entry='0x8c2018bc',static_record_address='0x8d4fba40',published_to='0x8d4f1890',
                    initial_static_record_field_20=1,allocated_object_or_launched_process=False,
                    steps=p.steps,boundary=creation_cut)
    return dict(stock_romhdr_caller_continuity=orig,isolated_original_allocator_prefixes=a,
                actual_lock_constructor_prefix=without_alias,
                actual_native_kdata_helper_copy=dict(source='0x8c1f5980',destination='0x8d4f1b80',bytes=128,
                    copy_sha256=sha(copied),steps=copy_steps,real_mmu_started=False),
                lock_constructor_with_only_copied_helper_projection=with_alias,
                first_process_constructor_prefix=first_proc,
                prepared_memory_sha256=INIT_SHA,live_tid=False,live_w32a=False)


def run(repo, decoded):
    require(subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()==BASE and
            version('pypcode')=='3.3.3','base or interpreter')
    tool = repo/'research/omega-native-open-blocker-001'
    life = tool/'genesis_002/filesys.lifecycle.py'
    vm_path = tool/'one_road/s4_field_291.py'
    recover = repo/'research/geometry_breakthrough/module_recovery_v13/recover_modules.py'
    for p,s in [(life,LIFESHA),(vm_path,VMSHA),(recover,DECSHA),(decoded/'address_map.json',MAP_SHA)]:
        pin(p,s)
    vm = runpy.run_path(str(vm_path))
    rd = runpy.run_path(str(recover))
    rom = rd['Image'](decoded)
    require(sha(rom.b)==ROM_SHA,'ROM identity')
    toc = next(t for t in rom.meta['rom_candidates'] if (t['romhdr_va'],t['nummods'])==(HDR,154))
    m = runpy.run_path(str(life))['Module']
    nk, f, co = [m(rom,toc,name,rd['ce_blocks']) for name in ['nk.exe','filesys.exe','coredll.dll']]
    ex = co.exports()
    v = runner(vm,rom,nk,f,co)
    return dict(schema='omega009-native-storage-chain-v1',base_commit=BASE,rom_sha256=ROM_SHA,rom_map_sha256=MAP_SHA,
               boot_dependencies=boot_static(nk,f,co,ex),boot_execution=boot_cases(rom,nk,v),
               detached_name_selection=control_paths(rom,toc,f,co,ex,v),
               actual_cold_ce_boot=False,system_apis_registered=False,real_w32h_handle=False,live_rom_bytes=False,
               cdfs_mounted=False,physical_test=False,provided_external_state=False,release='NO_GO')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo',type=Path)
    parser.add_argument('decoded',type=Path)
    args=parser.parse_args()
    print(json.dumps(run(args.repo,args.decoded),sort_keys=True,indent=2))
