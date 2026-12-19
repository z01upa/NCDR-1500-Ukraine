#!/usr/bin/env python3
"""Static ROM/aperture witness for GENESIS 003; no guest execution or MMIO model."""
from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import re
import runpy
import struct

PINS = {
    'image': 'ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906',
    'coverage': 'e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738',
    'decoder': '90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b',
}
TARGETS = [0xB2000000, 0xB9800000, 0xB1000001]
RELATED = [0xB1000000, 0xB1000002, 0xB1000003, 0xB1000007, 0xB1800000,
           0xB2800000, 0xB9500000, 0xB9900000, 0xB900000A, 0xB9A0000A,
           0x8D4F1C18, 0x8D4FDBA8, 0x8C1F494C]
MASK = (1<<32)-1


def require(condition, what):
    if not condition:
        raise ValueError(what)


def hx(n):
    return f'0x{n:08X}'


def find_all(data, needle):
    i = -1
    while (i := data.find(needle, i + 1)) != -1:
        yield i


class Sparse:
    def __init__(self, image, index):
        self.bytes = image
        self.base = index['base']
        self.regions = index['regions']
        self.starts = [x['start'] for x in self.regions]

    def read(self, addr, n):
        i = bisect_right(self.starts, addr) - 1
        require(i >= 0 and n >= 0 and self.regions[i]['present'] and
                addr + n <= self.regions[i]['end'], f'unmapped ROM bytes {hx(addr)}/{n}')
        return self.bytes[addr-self.base:addr-self.base+n]

    def u(self, addr, n=4):
        return int.from_bytes(self.read(addr,n),'little')

    def cstr(self, addr, wide=False):
        unit = 2 if wide else 1
        out = bytearray()
        for i in range(256):
            v=self.read(addr+i*unit, unit)
            if v == bytes(unit):
                return out.decode('utf-16le' if wide else 'ascii')
            out.extend(v)
        raise ValueError(f'unterminated ROM name {hx(addr)}')


@dataclass
class Section:
    owner: str
    index: int
    rva: int
    real: int
    flags: int
    data: bytes

    def read(self, addr, n):
        o=addr-self.real
        require(0 <= o <= len(self.data)-n, f'unmapped module bytes {hx(addr)}/{n}')
        return self.data[o:o+n]

    def u(self, addr, n=4):
        return int.from_bytes(self.read(addr, n), 'little')


@dataclass
class Module:
    name: str
    link: int
    edi: bytes
    sections: list

    def via_rva(self, addr, n):
        for s in self.sections:
            if s.rva <= addr <= s.rva + len(s.data) - n:
                return s.data[addr-s.rva:addr-s.rva+n]
        raise ValueError(f'no {self.name} RVA {hx(addr)}/{n}')

    def section_for_real(self, addr, n):
        return next(s for s in self.sections if s.real <= addr <= s.real + len(s.data) - n)

    def real_of_link(self, addr):
        rva=addr-self.link
        for s in self.sections:
            if s.rva <= rva < s.rva + len(s.data):
                return s.real + rva - s.rva
        raise ValueError('link address outside all module sections')

    def cstr(self, rva):
        out=bytearray()
        for i in range(256):
            q=self.via_rva(rva+i,1)
            if q == b'\0':
                return out.decode('ascii')
            out.extend(q)
        raise ValueError('long module string')


def module_exports(module):
    exp, _ = struct.unpack_from('<II', module.edi, 28)
    require(exp != 0, 'missing export directory')
    *_, base, all_fns, named, table, names, ordinals = struct.unpack(
        '<IIHHIIIIIII',module.via_rva(exp,40))
    require(0 <= named <= all_fns <= 65535, 'bad export extent')
    return {base+int.from_bytes(module.via_rva(ordinals+2*i,2),'little'):
            module.cstr(int.from_bytes(module.via_rva(names+4*i,4),'little'))
            for i in range(named)}


def module_import(module, iat):
    imports, _ = struct.unpack_from('<II',module.edi,36)
    require(imports != 0, 'missing import directory')
    for i in range(128):
        oft, stamp, chain, name, ft = struct.unpack('<5I',module.via_rva(imports+20*i,20))
        if not (oft or stamp or chain or name or ft):
            break
        for j in range(4096):
            x=int.from_bytes(module.via_rva((oft or ft)+4*j,4),'little')
            if not x:break
            if module.link+ft+4*j == iat:
                require(x&0x80000000,'expected import by ordinal')
                return (module.cstr(name), x & 0xFFFF)
    raise ValueError('IAT entry not found')


def recover(rom, index, inflate):
    toc = index['rom_candidates'][0]
    require(toc['romhdr_va']==0x8D2F66CC and toc['all_names_readable'], 'wrong TOC')
    sections, modules = [], {}
    all_desc, omitted = 0, 0
    for e in toc['modules']:
        name=rom.cstr(e['name_va'])
        require(name==e['name'], 'module name mismatch')
        edi=rom.read(e['e32_va'],100)
        n, _, _, link = struct.unpack_from('<HHII',edi)
        cur=[]
        all_desc+=n
        for i in range(n):
            vs,rva,ps,src,real,flags=struct.unpack('<6I',rom.read(e['o32_va']+24*i,24))
            if not vs or not ps:
                omitted+=1
                continue
            raw=rom.read(src,ps if flags&0x2000 else min(ps,vs))
            out=inflate(raw)[0][:vs] if flags&0x2000 else raw
            require(out and len(out)<=vs,'section payload extent')
            cur.append(Section(name,i,rva,real,flags,out))
        require(name.lower() not in modules,'duplicate module')
        modules[name.lower()]=Module(name,link,edi,cur)
        sections.extend(cur)
    records=[]
    nfiles = toc['romhdr_fields'][12]
    ftable = toc['romhdr_va']+84+32*len(modules)
    modes=Counter()
    for i in range(nfiles):
        flags,_,_,vs,ps,label,src=struct.unpack('<7I',rom.read(ftable+28*i,28))
        name=rom.cstr(label)
        if flags&0x800 and ps != vs:
            b=inflate(rom.read(src,ps))[0]
            mode='compressed unequal sizes'
        else:
            b=rom.read(src,ps)
            mode='stored equal sizes; compressed flag' if flags&0x800 else 'stored'
        require(len(b)==vs,'file payload extent')
        modes[mode]+=1
        records.append((name,b))
    require((len(modules),all_desc,len(sections),omitted,nfiles)==(154,676,674,2,619),
            'complete inventory changed')
    return dict(modes), records, modules, sections


def inst(ctx, space, pc):
    decoded=ctx.disassemble(space.read(pc,2),base_address=pc).instructions
    require(len(decoded)==1 and decoded[0].length==2,f'bad SH-4 instruction at {hx(pc)}')
    d=decoded[0]
    r=dict(pc=hx(pc),op=d.mnem,operands=d.body.strip())
    src=d.body.split(',')[0].strip()
    if src.startswith('0x') and d.mnem in ('mov.l','mov.w'):
        n=4 if d.mnem=='mov.l' else 2
        r['literal_at']=hx(int(src,16))
        r['literal']=hx(space.u(int(src,16),n))
    return r


def trace_straight(ctx, space, lo, hi):
    """Symbolic observations of unchanged instructions; unknown loads stay unknown.

    The only numeric loads here are PC-relative constants from immutable ROM.
    No fake hardware state, values, responses, or writes to a machine.
    """
    regs={}
    out=[]
    pending=None
    units={'mov.b':1,'mov.w':2,'mov.l':4}

    def get(s):
        return int(s[1:],0)&MASK if s.startswith('#') else regs[s]

    def expr(op,a,b=None):
        if isinstance(a,int) and (b is None or isinstance(b,int)):
            if op=='add':return (a+b)&MASK
            if op=='and':return a&b
            if op=='or':return a|b
            if op=='shll':return (a<<b)&MASK
            if op=='shr':return a>>b
            if op=='zext':return a & ((1<<(8*b))-1)
        return {'op':op,'a':a,'b':b}

    def addr(t):
        if t.startswith('@r'):
            return get(t[1:])
        m=re.fullmatch(r'@\((0x[0-9a-f]+),r(\d+)\)',t)
        require(m is not None, 'unsupported literal access')
        return (int(m.group(1),16)+get('r'+m.group(2)))&MASK

    for pc in range(lo,hi,2):
        row=inst(ctx,space,pc)
        op, fields = row['op'], row['operands']
        # Expressions retain dynamic read symbols, not values.
        args=[v.strip() for v in re.split(r',\s*(?![^()]*\))', fields)]
        old=pending
        pending=None
        if 'literal' in row:regs[args[1]]=int(row['literal'],16)
        elif op=='mov':regs[args[1]]=get(args[0])
        elif op in ('add','and','or'):
            regs[args[1]]=expr(op,get(args[1]),get(args[0]))
        elif op in ('shll','shll16'):
            regs[args[0]]=expr('shll',get(args[0]),1 if op=='shll' else 16)
        elif op in ('extu.b','extu.w'):
            regs[args[1]]=expr('zext',get(args[0]),1 if op=='extu.b' else 2)
        elif op=='shad':
            v=get(args[0])
            require(v&0x80000000,'expected right-shift')
            n=32-(v&31)
            a=get(args[1])
            require(isinstance(a,dict) and a['op']=='and','in this trace an AND bounds the sign')
            regs[args[1]]=expr('shr',a,n)
        elif op in units and args[0].startswith('@'):
            a=addr(args[0])
            sym={'read_at':hx(a),'width':units[op],'pc':hx(pc)}
            regs[args[1]]=sym
            out.append(dict(op='read_intent',**sym))
        elif op in units and args[1].startswith('@'):
            a, v=addr(args[1]),get(args[0])
            if isinstance(v,int):
                v=hx(v&((1<<(units[op]*8))-1))
            out.append(dict(op='write_intent',pc=hx(pc),address=hx(a),width=units[op],value=v))
        elif op in ('jsr','rts'):
            pending=dict(op=op,pc=hx(pc),target=hx(get(args[0][1:])) if op=='jsr' else None)
        else:
            require(op=='nop',f'unsupported in static trace {row}')
        if old:
            require(pc==int(old['pc'],16)+2,'delay slot order')
            out.append(old)
    require(pending is None,'trace ends before delay slot')
    return out


def corpus_census(rom, sections, files, keys):
    results={}
    raw=[(r['start'],rom.read(r['start'],r['size']))
            for r in rom.regions if r['present']]
    for t in keys:
        needles=struct.pack('<I',t)
        mapped=[a+i for a,d in raw for i in find_all(d,needles)]
        data_count=sum(sum(1 for _ in find_all(d, needles)) for _,d in files)
        xrefs=[]
        section_count=0
        for s in sections:
            for o in find_all(s.data,needles):
                section_count+=1
                addr=s.real+o
                if not (s.flags&0x20000000) or addr&3:
                    continue
                # mov.l @(disp,PC),Rn: forward displacement 0..1020;
                # opcode extraction independently of the disassembler.
                k = max(0,o-1024)
                k += (k+s.real)&1
                for p in range(k,o,2):
                    op=struct.unpack_from('<H',s.data,p)[0]
                    pc=s.real+p
                    if op>>12!=13 or ((pc+4)&~3)+4*(op&255)!=addr:
                        continue
                    # NK real addresses are slots from O32; for the executable
                    # ROM mapping use known link base + RVA, not a flat guess.
                    xrefs.append(dict(module=s.owner,section=s.index,
                         o32_pc=hx(pc),o32_pool=hx(addr),rn=(op>>8)&15,
                         rva=hx(s.rva+p),pool_rva=hx(s.rva+o)))
        results[hx(t)]=dict(mapped_occurrences=len(mapped),
                          mapped_4aligned=sum(a%4==0 for a in mapped),
                          module_section_occurrences=section_count,
                          rom_file_occurrences=data_count,
                          executable_movl_pool_candidates=xrefs)
    return results


def run(image, index, decode_source):
    import pypcode
    inputs=dict(image=image,coverage=index,decoder=decode_source)
    for k,p in inputs.items():
        require(sha256(p.read_bytes()).hexdigest()==PINS[k],f'bad {k} SHA')
    require(version('pypcode')=='3.3.3','expected PyPcode 3.3.3')
    meta=json.loads(index.read_text())
    rom=Sparse(image.read_bytes(),meta)
    inflate=runpy.run_path(str(decode_source))['ce_blocks']
    modes,files,modules,sections=recover(rom,meta,inflate)
    aliases={hx(t): [hx(t), hx(t^0x20000000), hx(t&0x1FFFFFFF)] for t in TARGETS}
    census=corpus_census(rom,sections,files,sorted(set(TARGETS+RELATED+
                [int(a,16) for z in aliases.values() for a in z])))
    ctx=pypcode.Context('SuperH4:LE:32:default')
    for c in census.values():
        for x in c['executable_movl_pool_candidates']:
            m=modules[x['module'].lower()]
            x['link_pc']=hx(m.link+int(x['rva'],16))
            x['link_pool']=hx(m.link+int(x['pool_rva'],16))

    know=[
        (0xB2000000,'nk.exe',0x8C1F495C,0x8C1F4960,'mov.b','read'),
        (0xB2000000,'nk.exe',0x8C213898,0x8C21389C,'mov.b','read'),
        (0xB2000000,'nk.exe',0x8C213A72,0x8C213A74,'mov.b','read'),
        (0xB2000000,'nk.exe',0x8C213F58,0x8C213F5C,'mov.b','read'),
        (0xB2000000,'nk.exe',0x8C214124,0x8C214128,'mov.b','read'),
        (0xB9800000,'nk.exe',0x8C1F4980,0x8C1F4982,'mov.w','read'),
        (0xB9800000,'nk.exe',0x8C2143BC,0x8C2143C0,'mov.w','write'),
        (0xB9800000,'nk.exe',0x8C21454C,0x8C21454E,'mov.w','write'),
        (0xB9800000,'nk.exe',0x8C214684,0x8C214686,'mov.w','write'),
        (0xB9800000,'nk.exe',0x8C214FE2,0x8C214FE6,'mov.b','write'),
        (0xB9800000,'nk.exe',0x8C215002,0x8C215006,'mov.b','write'),
        (0xB1000001,'nk.exe',0x8C1F4630,0x8C1F4634,'mov.b','write'),
        (0xB1000001,'nk.exe',0x8C1F4630,0x8C1F4656,'mov.b','write'),
        (0xB1000001,'nk.exe',0x8C214670,0x8C214680,'mov.b','write'),
        (0xB1000001,'nk.exe',0x8C214F92,0x8C214F94,'mov.b','read'),
        (0xB1000001,'nk.exe',0x8C214F92,0x8C214F98,'mov.b','write'),
    ]
    events=[]
    for t,mod,load,access,op,rw in know:
        aa=inst(ctx,rom,load);bb=inst(ctx,rom,access)
        require(aa['literal']==hx(t) and bb['op']==op, 'changed direct anchor')
        src,dst=bb['operands'].split(',',1)
        require((src if rw=='read' else dst).startswith('@'),'wrong access orientation')
        events.append(dict(target=hx(t),module=mod,pool=aa['literal_at'],
                       load=aa['pc'],access=bb['pc'],op=op,operands=bb['operands'],
                       direction=rw,width=1 if op=='mov.b' else 2))

    early=trace_straight(ctx,rom,0x8C1F495C,0x8C1F499A)
    uart=trace_straight(ctx,rom,0x8C1F4630,0x8C1F465E)
    require([(e.get('pc'),e.get('address'),e.get('value')) for e in early if e.get('address')==hx(0xFF800000)]==
            [('0x8C1F497C','0xFF800000','0x00000008'),('0x8C1F4998','0xFF800000','0x00000009')],
            'BCR1 transition unchanged')
    require(early[-1]==dict(op='jsr',pc=hx(0x8C1F4996),target=hx(0x8C1F4630)),
            'incorrect call/delay chronology')
    require(any(e.get('pc')==hx(0x8C1F4656) and e.get('address')==hx(TARGETS[2]) for e in uart),
            'lost divisor high write')

    plans=[
        dict(module='ssi.dll',src=0xB2000000,load=0x00985250,call=0x00985254,thunk=0x0098763C,
             setup=[0x0098524C,0x0098524E,0x00985250,0x00985252,0x00985254,0x00985256],
             length=1),
        dict(module='pcmcia.dll',src=0xB9800000,load=0x00931304,call=0x00931308,thunk=0x00936FC0,
             setup=[0x00931302,0x00931304,0x00931306,0x00931308,0x0093130A,
                    0x00931314,0x00931316,0x00931318,0x0093131A,0x0093131C,0x0093131E],
             length=2),
        dict(module='serial.dll',src=0xB1000000,load=0x00953AE2,call=0x00953A00,thunk=0x009556C0,
             setup=[0x00953ACE,0x00953AD0,0x00953AE2,0x00953AE4,0x00953AE6,0x00953AE8,
                    0x00953AEA,0x009539BC,0x009539BE,0x009539F8,0x009539FA,0x009539FC,
                    0x009539FE,0x00953A00,0x00953A02],
             length=1024),
    ]
    imports=[]
    ex=module_exports(modules['coredll.dll'])
    for row in plans:
        m=modules[row['module']]
        def di(a):
            a=m.real_of_link(a)
            return inst(ctx,m.section_for_real(a,2),a)
        load=di(row['load']);require(load['literal']==hx(row['src']),'wrong mapped source')
        at=di(row['thunk'])
        dll,ordina=module_import(m,int(at['literal'],16))
        require(dll.lower()=='coredll.dll' and (ordina,ex[ordina])==(560,'VirtualCopy'),
                'wrong import')
        info=dict(module=m.name,src=hx(row['src']),size=row['length'],flags=hx(0x204),
                   link_call=hx(row['call']),link_thunk=hx(row['thunk']),
                   link_iat=at['literal'],called_api=f'{dll}!{ex[ordina]}',
                   ordinal=ordina,anchors=[di(a) for a in row['setup']])
        if m.name.lower()=='pcmcia.dll':
            p=di(0x00936FA8)
            dll,ordina=module_import(m,int(p['literal'],16))
            require(dll.lower()=='coredll.dll' and ex[ordina]=='VirtualSetPageFlags',
                    'wrong subsequent PCMCIA import')
            info['next_static_call']=dict(ordinal=ordina,callee=ex[ordina],args_after_dest=[2,10,0])
        imports.append(info)

    # Only short semantic tags, not OEM message text, are emitted.
    model_cases={3:(0x8C21416C,0x8C1F31FC,'C2/5'),
                 4:(0x8C214160,0x8C1F31C4,'C1'),
                 5:(0x8C214166,0x8C1F31E0,'C2'),
                 6:(0x8C214178,0x8C1F3248,'future use'),
                 7:(0x8C214172,0x8C1F3218,'SH7750S'),
                 'otherwise':(0x8C21417E,0x8C1F326C,'Unknown board design')}
    labels={}
    for k,(pc,label,tag) in model_cases.items():
        q=inst(ctx,rom,pc)
        require(q['literal']==hx(label) and tag in rom.cstr(label,wide=True),'board label not linked')
        labels[str(k)]=dict(pc=hx(pc),text_at=hx(label),tag=tag)
    for addr,tag in ((0x8C1F3150,'OEMInit'),(0x8C1F1284,'ExtUART0'),
                     (0x8C1F1284,'0x1'),(0x8C1F334C,'SYSINTR_PCMCIA_FUNCTIONAL')):
        require(tag in rom.cstr(addr,wide=True),'missing semantic corroboration')

    chosen=[
      0x8C1F3ED8,0x8C1F3EE8,0x8C1F3F22,0x8C1F3F2C,0x8C1F3F2E,
      0x8C1F3E2A,0x8C1F3E54,0x8C1F3E56,
      0x8C1F4674,0x8C1F4676,0x8C1F4684,0x8C1F46A4,0x8C1F46BE,0x8C1F46C0,0x8C1F46D6,0x8C1F46DC,
      0x8C1F4784,0x8C1F4706,0x8C1F470A,0x8C1F4728,
      0x8C1F4910,0x8C1F4916,0x8C1F4918,0x8C1F491C,0x8C1F4932,0x8C1F4938,
      0x8C1F499A,0x8C1F499C,0x8C1F49A0,0x8C1F49A2,0x8C1F49A6,0x8C1F49A8,0x8C1F49B2,
      0x8C1F49B4,0x8C1F49BA,0x8C1F49BC,0x8C1F49BE,0x8C1F4CB0,0x8C1F4CD0,0x8C1F4CEC,0x8C1F4CF0,
      0x8C1F3FA0,0x8C1F3FA6,0x8C1F3FA8,0x8C1F4CF6,0x8C1F4CFC,0x8C1F4D00,0x8C1F4D08,
      0x8C1F4D12,0x8C1F4D16,0x8C1F4D26,0x8C1F4D2C,0x8C1F4D30,
      0x8C2138AE,0x8C2138B8,0x8C2138BC,0x8C213A78,0x8C213A9A,0x8C213A9C,0x8C213AC4,
      0x8C213F6E,0x8C213F80,0x8C213F92,0x8C214134,0x8C21413A,
      0x8C214380,0x8C2143C2,0x8C2143C4,0x8C2143C8,
      0x8C21451A,0x8C214550,0x8C214582,0x8C21462C,0x8C214632,0x8C214672,0x8C21467C,0x8C214688,0x8C2146CE,
      0x8C214204,0x8C214208,0x8C21420C,0x8C214210,0x8C214214,0x8C214218,
      0x8C214F94,0x8C214F96,0x8C214F98,0x8C215008,0x8C21500C,
    ]
    expanded_keys = {hx(x) for x in TARGETS + [0x8D4F1C18,0x8D4FDBA8,0xB1000000]}
    for k,c in census.items():
        if k not in expanded_keys:
            xx=c.pop('executable_movl_pool_candidates')
            c['executable_movl_pool_counts_by_module']=dict(Counter(x['module'] for x in xx))
    return dict(scope='read-only ROM evidence; exact words/pools plus selected dataflow; no device access',
       pins_sha256=PINS,inventory=dict(modules=len(modules),o32_nonempty=len(sections),
          materialized_section_bytes=sum(len(x.data) for x in sections),
          mapped_bytes=meta['mapped_bytes'],holes=meta['holes'],rom_files=len(files),
          expanded_rom_file_bytes=sum(len(b) for _,b in files),rom_file_storage_modes=modes),
       numeric_aliases_only=aliases,
       bus_areas={hx(t):dict(physical=hx(t&0x1FFFFFFF),bsc_area=(t&0x1FFFFFFF)>>26)
                  for t in TARGETS+[0xB9500000,0xB9900000,0xB9A0000E,0xB900000E]},
       census=census,confirmed_direct_targets=events,pc_relative_virtualcopy=imports,
       early_symbolic_intents=early,uart_symbolic_intents=uart,
       board_label_anchors=labels,selected_downstream_instructions=[inst(ctx,rom,a) for a in chosen],
       bcr1_transition=dict(initial_store=8,next_store=9,dram_type=(8>>2)&7,
          pre_read_a56pcm=8&1,post_read_a56pcm=9&1,ptea_early=13,ptea_mirror_store=5),
       physical_register_replies_observed=False,kernel_boot_confirmed=False,
       w32a_registered=False,verdict='NO_GO')


def main():
    p=ArgumentParser(description=__doc__)
    for name in ('image','coverage','decoder'):
        p.add_argument(name,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.image,a.coverage,a.decoder),ensure_ascii=False,sort_keys=True,separators=(",",":")))


if __name__=='__main__':
    main()
