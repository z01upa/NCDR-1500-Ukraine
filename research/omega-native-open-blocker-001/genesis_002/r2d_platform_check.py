"""Observe real QEMU R2D FlatView without executing an OEM image."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess


def run(qemu, bios, startup):
    args=[qemu,'-M','r2d','-S','-nodefaults','-display','none','-nic','none','-serial','none']
    if bios:
        args += ['-L',str(bios)]
    data=json.loads(startup.read_text())
    probes=[]
    for d in data['static_pre_mmu']['board_requirements']:
        va, pa = (int(d[k],16) for k in ('uncached','physical'))
        if not 0xA0000000<=va<0xC0000000 or pa != (va & 0x1fffffff):
            raise ValueError('not a direct P2 projection')
        probes.append((f'Siemens board read at {d["pc"]}', pa, d['width']))
    store = data['static_instructions']['external_byte_store_p1']
    if (store[0].get('literal'), store[2].get('op')) != ('0xB1000001','mov.b'):
        raise ValueError('unexpected OEM board write reference')
    probes.append((f'Siemens board write at {store[2]["pc"]}',0xB1000001 & 0x1fffffff,1))
    stack = int(data['static_pre_mmu']['first_stack_store_physical'],16)
    probes.extend([('OEM startup stack (RAM positive control)',stack,4),
                   ('QEMU native IDE control positive',0x1400080C,2),
                   ('QEMU native IDE data positive',0x14001000,2)])
    cases={}
    for label,drive in [('no_media_backend',[]),
                        ('empty_ATAPI_tray',['-drive','if=ide,index=0,media=cdrom'])]:
        proc=subprocess.run(args+drive+['-monitor','stdio'],input='info mtree -f\nquit\n',
                            text=True,capture_output=True,timeout=30,check=True)
        candidate=[x for x in proc.stdout.split('FlatView #') if ' AS "memory", root: system' in x]
        if len(candidate)!=1:
            raise ValueError('no unique system FlatView')
        ranges=[(int(l,16),int(h,16),name.strip()) for l,h,name in
                re.findall(r'^  ([0-9a-f]+)-([0-9a-f]+) \([^\n]+\): ([^\n]+)$',candidate[0],re.M)]
        if len(ranges)<10:
            raise ValueError('wrong FlatView')
        table=[{'probe':label,'physical':hex(addr),'width':w,
                 'named_regions':[r for lo,hi,r in ranges if lo<=addr<=hi-w+1]}
                  for label,addr,w in probes]
        if len(table)!=6 or any(x['named_regions'] for x in table[:3]) or \
                any(not x['named_regions'] for x in table[3:]):
            raise ValueError('R2D mapping changed: reassess scope')
        cases[label]=dict(named_regions_count=len(ranges),probes=table)
    return dict(qemu=subprocess.check_output([qemu,'--version'],text=True).splitlines()[0],
                startup_receipt_sha256=sha256(startup.read_bytes()).hexdigest(),
                stopped_at_cpu_reset=True, no_oem_code_executed=True,
                flatview_scope='named system regions; unmapped read value not assumed',
                cases=cases,live_ce=False,release='NO_GO')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--qemu',default='qemu-system-sh4')
    p.add_argument('--qemu-data',type=Path)
    p.add_argument('--startup',type=Path,default=Path(__file__).with_name('integration_startup.json'))
    a=p.parse_args()
    print(json.dumps(run(a.qemu,a.qemu_data,a.startup),sort_keys=True,indent=2))
